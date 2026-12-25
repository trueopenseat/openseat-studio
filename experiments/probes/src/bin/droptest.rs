//! The drop that a program started as root would do itself.
//!   droptest std USER PROG...     CommandExt uid and gid, as stable Rust has them
//!   droptest seq USER PROG...     re-exec, then the checklist with rustix, then exec
//!   droptest seq-as-listed USER PROG...  the same in the order the text lists
//! NNP=0 in the environment leaves no_new_privs off.
use rustix::process::{Gid, Uid, getgroups, getpid};
use rustix::thread as th;
use std::error::Error;
use std::os::unix::process::CommandExt;
use std::process::Command;

fn bounding_drop() -> Result<(), String> {
    for bit in 0..64u32 {
        let Some(cap) = th::CapabilitySet::from_bits(1u64 << bit) else {
            continue;
        };
        if th::capability_is_in_bounding_set(cap).unwrap_or(false) {
            th::remove_capability_from_bounding_set(cap)
                .map_err(|e| format!("bounding set, capability {bit}: {e}"))?;
        }
    }
    Ok(())
}

fn seq(name: &str, prog: &[String], as_listed: bool) -> Result<(), Box<dyn Error>> {
    let nnp = std::env::var("NNP").as_deref() != Ok("0");
    // 1 resolve
    let user = uzers::get_user_by_name(name).ok_or("no such account")?;
    let (u, g) = (
        Uid::from_raw(user.uid()),
        Gid::from_raw(user.primary_group_id()),
    );
    let mut want: Vec<u32> = uzers::get_user_groups(name, g.as_raw())
        .ok_or("groups")?
        .iter()
        .map(|x| x.gid())
        .collect();
    want.sort_unstable();
    want.dedup();
    let gids: Vec<Gid> = want.iter().map(|x| Gid::from_raw(*x)).collect();
    // 2 descriptors: nothing safe in std or rustix closes a descriptor that
    // this program does not own, so the probe only looks.
    let inherited: Vec<String> = studio_host_probes::facts("self")["fds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .filter(|f| !matches!(f.split('=').next(), Some("0" | "1" | "2")))
        .collect();
    println!("inherited descriptors: {inherited:?}");
    if std::env::var("CLOSE").is_ok() {
        for f in &inherited {
            nix::unistd::close(f.split('=').next().unwrap().parse::<i32>()?)?;
        }
        println!("closed them with nix::unistd::close");
    }
    println!("threads: {}", studio_host_probes::facts("self")["Threads"]);
    if !as_listed {
        th::set_keep_capabilities(false)?;
        th::clear_ambient_capability_set()?;
        bounding_drop()?;
    }
    // 4 groups, gid, uid
    th::set_thread_groups(&gids)?;
    th::set_thread_res_gid(g, g, g)?;
    th::set_thread_res_uid(u, u, u)?;
    // 5 capabilities
    let none = th::CapabilitySet::empty();
    th::set_capabilities(
        None,
        th::CapabilitySets {
            effective: none,
            permitted: none,
            inheritable: none,
        },
    )?;
    if as_listed {
        th::clear_ambient_capability_set()?;
        bounding_drop()?;
    }
    // 6
    if nnp {
        th::set_no_new_privs(true)?;
    }
    // 7
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    std::env::set_current_dir("/")?;
    // 8 verify
    let mut have: Vec<u32> = getgroups()?.iter().map(|x| x.as_raw()).collect();
    have.sort_unstable();
    let status = studio_host_probes::facts("self");
    let four = |x: u32| format!("{x} {x} {x} {x}");
    if have != want
        || status["Uid"] != four(u.as_raw())
        || status["Gid"] != four(g.as_raw())
        || status["CapEff"] != "0000000000000000"
    {
        return Err(format!("verification failed: {have:?} wanted {want:?}, {status}").into());
    }
    println!(
        "verified: pid {} uid {} gid {} groups {have:?}",
        getpid(),
        u.as_raw(),
        g.as_raw()
    );
    // 9
    Err(Command::new(&prog[0])
        .args(&prog[1..])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .exec()
        .into())
}

fn main() -> Result<(), Box<dyn Error>> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a[0].as_str() {
        "std" => {
            let user = uzers::get_user_by_name(&a[1]).ok_or("no such account")?;
            let s = Command::new(&a[2])
                .args(&a[3..])
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .uid(user.uid())
                .gid(user.primary_group_id())
                .status()?;
            println!("std: {s}");
            Ok(())
        }
        "seq" | "seq-as-listed" => {
            let s = Command::new("/proc/self/exe")
                .arg(format!("child-{}", a[0]))
                .args(&a[1..])
                .status()?;
            println!(
                "parent still uid {}, child {s}",
                rustix::process::getuid().as_raw()
            );
            Ok(())
        }
        "child-seq" => seq(&a[1], &a[2..], false),
        "child-seq-as-listed" => seq(&a[1], &a[2..], true),
        "facts" => {
            println!(
                "{}",
                serde_json::to_string(&studio_host_probes::facts("self"))?
            );
            Ok(())
        }
        _ => Err("usage".into()),
    }
}
