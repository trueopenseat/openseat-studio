//! `check` that root has started goes on as the account of the server
//! (HOST-04), after the one checklist for giving up root (HLPR-05). Only the
//! server may ask the helper, and what root can read says nothing about what
//! the server can read.

use crate::output::{Failure, Result};
use openseat_studio_server::check::{WrongPeer, server_account, wrong_peer};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::identity::PosixIdentity;
use rustix::fs::Mode;
use rustix::thread::CapabilitySet;
use rustix::{process, thread};
use std::collections::BTreeSet;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

/// The variables that go with it, beside a fixed search path.
const KEPT: [&str; 3] = ["LANG", "LC_ALL", "TZ"];
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Replaces this process by a `check` of the server account. It comes back
/// where there is nothing to give up or no such account, and with an error
/// where a step has failed: then nothing may go on.
///
/// It has to run before the process has a thread.
pub fn go_on(config: &Path, probe_external: bool, json: bool) -> Result<()> {
    if !process::geteuid().is_root() {
        return Ok(());
    }
    let Some(account) = server_account().filter(|a| a.uid != 0 && a.gid != 0) else {
        return Ok(());
    };
    // Whatever needs root or a path as root sees it comes first.
    let failed = |step: &str| {
        Failure::from(
            Error::new(
                ErrorCode::InternalUnexpected,
                format!(
                    "Root could not be given up for the account {}: {step}.",
                    account.name
                ),
            )
            .with("step", step.to_owned()),
        )
    };
    let program = std::env::current_exe().map_err(|_| failed("the path of the program"))?;
    let config = std::path::absolute(config).map_err(|_| failed("the path of the file"))?;
    // One thread, and it ends with the block.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let runtime = runtime.map_err(|_| failed("the question to the helper"))?;
    let answered = runtime.block_on(wrong_peer());
    drop(runtime);

    let mut command = Command::new(program);
    command
        .arg("check")
        .arg("--config")
        .arg(config)
        .current_dir("/")
        .env_clear()
        .env("PATH", PATH);
    for name in KEPT {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    if probe_external {
        command.arg("--probe-external");
    }
    if json {
        command.arg("--json");
    }
    if let Some(answered) = answered {
        let word = match answered {
            WrongPeer::Refused => "refused",
            WrongPeer::Answered => "answered",
        };
        command.args(["--root-was", word]);
    }
    give_up(&account).map_err(|step| failed(&step))?;
    let _ = command.exec();
    Err(failed("the start of the program"))
}

/// The steps in their order. The name of the one that failed is the error.
fn give_up(account: &PosixIdentity) -> std::result::Result<(), String> {
    // Everything that this program opens is closed by the next one. What a
    // shell has left open cannot be closed without unsafe code, so it is
    // named instead.
    let left = left_open().ok_or("the open files")?;
    if !left.is_empty() {
        let words: Vec<String> = left.iter().map(|n| format!("{n}>&-")).collect();
        return Err(format!(
            "the shell has left files open, close them with {}",
            words.join(" ")
        ));
    }
    let step = |name: &'static str| move |_| name.to_owned();
    thread::set_keep_capabilities(false).map_err(step("the keeping of capabilities"))?;
    thread::clear_ambient_capability_set().map_err(step("the ambient capabilities"))?;
    for bit in 0..64 {
        let one = CapabilitySet::from_bits_retain(1 << bit);
        // The kernel does not know the ones above its last.
        if let Ok(true) = thread::capability_is_in_bounding_set(one) {
            thread::remove_capability_from_bounding_set(one)
                .map_err(step("the bounding set of capabilities"))?;
        }
    }
    let gid = process::Gid::from_raw(account.gid);
    let uid = process::Uid::from_raw(account.uid);
    let groups: Vec<_> = groups_of(account)
        .into_iter()
        .map(process::Gid::from_raw)
        .collect();
    thread::set_thread_groups(&groups).map_err(step("the groups"))?;
    thread::set_thread_res_gid(gid, gid, gid).map_err(step("the group"))?;
    // This also empties the permitted and the effective capabilities.
    thread::set_thread_res_uid(uid, uid, uid).map_err(step("the user"))?;
    thread::set_no_new_privs(true).map_err(step("the end of new privileges"))?;
    process::umask(Mode::from_raw_mode(0o077));
    let status = std::fs::read_to_string("/proc/thread-self/status")
        .map_err(|_| "the reading back".to_owned())?;
    if is_given_up(&status, account) {
        Ok(())
    } else {
        Err("the reading back".to_owned())
    }
}

fn groups_of(account: &PosixIdentity) -> BTreeSet<u32> {
    account
        .groups
        .iter()
        .copied()
        .chain([account.gid])
        .collect()
}

/// The descriptors above standard error that the next program would keep.
fn left_open() -> Option<Vec<u32>> {
    const CLOEXEC: u32 = 0o2_000_000;
    let mut left = Vec::new();
    for entry in std::fs::read_dir("/proc/self/fdinfo").ok()? {
        let number: u32 = entry.ok()?.file_name().to_str()?.parse().ok()?;
        if number <= 2 {
            continue;
        }
        // The one that reads this directory is gone now, or is ours.
        let Ok(info) = std::fs::read_to_string(format!("/proc/self/fdinfo/{number}")) else {
            continue;
        };
        let flags = info.lines().find_map(|l| l.strip_prefix("flags:"))?;
        if u32::from_str_radix(flags.trim(), 8).ok()? & CLOEXEC == 0 {
            left.push(number);
        }
    }
    left.sort_unstable();
    Some(left)
}

/// Whether the kernel says what was meant, for each of the ids that a process
/// has.
fn is_given_up(status: &str, account: &PosixIdentity) -> bool {
    let words = |name: &str| {
        let line = status.lines().find_map(|l| l.strip_prefix(name))?;
        Some(line.split_whitespace().collect::<Vec<_>>())
    };
    let all = |name: &str, id: u32| {
        words(name).is_some_and(|w| w.len() == 4 && w.iter().all(|w| w.parse() == Ok(id)))
    };
    let none = |name: &str| words(name).is_some_and(|w| w.concat().bytes().all(|b| b == b'0'));
    let groups = words("Groups:").and_then(|w| w.iter().map(|w| w.parse().ok()).collect());
    all("Uid:", account.uid)
        && all("Gid:", account.gid)
        && groups == Some(groups_of(account))
        && ["CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"]
            .into_iter()
            .all(none)
        && words("NoNewPrivs:") == Some(vec!["1"])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HLPR-05, step 8: one id that is not the one that was meant is enough.
    #[test]
    fn what_the_kernel_says_is_read_back() {
        let account = PosixIdentity {
            uid: 990,
            gid: 980,
            groups: vec![980, 44],
            name: "openseat-studio".into(),
            home: "/".into(),
            shell: "/usr/sbin/nologin".into(),
        };
        let good = "Name:\tx\nUid:\t990\t990\t990\t990\nGid:\t980\t980\t980\t980\nGroups:\t44 980 \nCapInh:\t0\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\n";
        assert!(is_given_up(good, &account));
        for (from, to) in [
            ("990\t990\t990\t990", "990\t990\t0\t990"),
            ("980\t980\t980\t980", "980\t980\t980\t0"),
            ("44 980", "0 44 980"),
            ("44 980", "980"),
            ("CapBnd:\t0000000000000000", "CapBnd:\t0000000000200000"),
            ("CapPrm:", "Other:"),
            ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
        ] {
            assert!(!is_given_up(&good.replacen(from, to, 1), &account), "{to}");
        }
        assert!(!is_given_up("", &account));
    }
}
