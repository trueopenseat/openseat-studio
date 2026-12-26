//! What the init containers do. The exit codes: 10 home missing, 11 home not
//! owned or too open, 12 another identity, 13 no shell, 14 no signal.

use crate::{Failure, Options};
use rustix::process::{Pid, Signal, kill_process};
use std::fmt::Write as _;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;

pub fn install(args: &[String]) -> Result<i32, Failure> {
    let dir = args.first().ok_or("where to?")?;
    let to = Path::new(dir).join("openseat-studio-agent");
    std::fs::copy(std::env::current_exe()?, &to)?;
    std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o555))?;
    // The agent of the product travels beside the stand-in, where the image has it.
    if Path::new("/real-agent").exists() {
        std::fs::copy("/real-agent", Path::new(dir).join("real-agent"))?;
        std::fs::set_permissions(
            Path::new(dir).join("real-agent"),
            std::fs::Permissions::from_mode(0o555),
        )?;
    }
    Ok(0)
}

fn stop(code: i32, why: &str) -> Result<i32, Failure> {
    let _ = std::fs::write("/dev/termination-log", why);
    println!("init-pod: {code} {why}");
    Ok(code)
}

fn ids(status: &str, key: &str) -> Vec<u32> {
    let line = status.lines().find_map(|l| l.strip_prefix(key));
    line.unwrap_or("")
        .split_whitespace()
        .filter_map(|t| t.parse().ok())
        .collect()
}

/// Keeps every entry of the image but those with this name or this number.
fn merged(image: &str, name: &str, id: u32, own: &str) -> String {
    let mut text = String::new();
    for line in image.lines().filter(|l| !l.is_empty()) {
        let mut parts = line.split(':');
        let same = parts.next() == Some(name) || parts.nth(1) == Some(&id.to_string());
        if !same {
            let _ = writeln!(text, "{line}");
        }
    }
    let _ = writeln!(text, "{own}");
    text
}

pub fn run(args: &[String]) -> Result<i32, Failure> {
    let o = Options::read(args)?;
    let uid = u32::try_from(o.number("uid", 0)?)?;
    let gid = u32::try_from(o.number("gid", 0)?)?;
    let name = o.need("name")?;
    let home = o.need("home")?;
    let out = Path::new(o.need("out")?);
    let allocated = o.need("mode")? == "allocated";
    let mut extra: Vec<u32> = o
        .text("groups")
        .unwrap_or("")
        .split(',')
        .filter_map(|t| t.parse().ok())
        .collect();

    let status = std::fs::read_to_string("/proc/self/status")?;
    let mut groups = ids(&status, "Groups:");
    println!(
        "init-pod: Uid {:?} Gid {:?} Groups {groups:?}",
        ids(&status, "Uid:"),
        ids(&status, "Gid:")
    );
    let mut wanted = extra.clone();
    for list in [&mut groups, &mut wanted] {
        // The primary group may stand in the list or not.
        list.push(gid);
        list.sort_unstable();
        list.dedup();
    }
    let all = |key, id| ids(&status, key).iter().all(|i| *i == id);
    if !all("Uid:", uid) || !all("Gid:", gid) || groups != wanted {
        return stop(
            12,
            &format!("identity: groups {groups:?}, expected {wanted:?}"),
        );
    }

    let runs = |p: &str| std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0);
    let Some(shell) = ["/bin/bash", "/bin/sh"].into_iter().find(|p| runs(p)) else {
        return stop(13, "no shell");
    };
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let own = format!("{name}:x:{uid}:{gid}:{name}:{home}:{shell}");
    std::fs::write(out.join("passwd"), merged(&passwd, name, uid, &own))?;
    let mut group = std::fs::read_to_string("/etc/group").unwrap_or_default();
    group = merged(&group, name, gid, &format!("{name}:x:{gid}:"));
    extra.retain(|g| *g != gid);
    for g in extra {
        if !group
            .lines()
            .any(|l| l.split(':').nth(2) == Some(&g.to_string()))
        {
            let _ = writeln!(group, "g{g}:x:{g}:{name}");
        }
    }
    std::fs::write(out.join("group"), group)?;
    for f in ["passwd", "group"] {
        std::fs::set_permissions(out.join(f), std::fs::Permissions::from_mode(0o444))?;
    }

    if allocated
        && !Path::new(home).exists()
        && let Err(e) = std::fs::DirBuilder::new().mode(0o700).create(home)
    {
        return stop(11, &format!("home cannot be made: {e}"));
    }
    let Ok(facts) = std::fs::symlink_metadata(home) else {
        return stop(10, "home missing");
    };
    println!(
        "init-pod: home uid {} gid {} mode {:o}",
        facts.uid(),
        facts.gid(),
        facts.mode() & 0o7777
    );
    if !facts.is_dir() || facts.uid() != uid || facts.mode() & 0o022 != 0 {
        return stop(11, "home is not owned or too open");
    }

    let mut child = std::process::Command::new(std::env::current_exe()?)
        .arg("nothing")
        .spawn()?;
    let pid = Pid::from_child(&child);
    if let Err(e) = kill_process(pid, Signal::TERM) {
        let _ = child.kill();
        return stop(14, &format!("a signal is refused: {e}"));
    }
    let ended = child.wait()?;
    let profile = std::fs::read_to_string("/proc/self/attr/current").unwrap_or_default();
    println!(
        "init-pod: signal works ({ended}), profile {}",
        profile.trim()
    );
    Ok(0)
}
