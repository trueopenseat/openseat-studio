//! The resolver child under a deadline.
//!   resolve NAME [LIB] [DEADLINE_MS]     LIB is uzers (default), nix or getent
use serde_json::json;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn child(name: &str, lib: &str) {
    let v = if lib == "nix" {
        match nix::unistd::User::from_name(name) {
            Ok(Some(u)) => {
                let c = std::ffi::CString::new(name).unwrap();
                let g = nix::unistd::getgrouplist(&c, u.gid)
                    .map(|g| g.iter().map(|x| x.as_raw()).collect::<Vec<_>>());
                json!({"uid": u.uid.as_raw(), "gid": u.gid.as_raw(), "name": u.name, "groups": g.map_err(|e| e.to_string()).unwrap_or_default()})
            }
            Ok(None) => json!({"no_such_account": true}),
            Err(e) => json!({"error": e.to_string()}),
        }
    } else {
        match uzers::get_user_by_name(name) {
            Some(u) => {
                json!({"uid": u.uid(), "gid": u.primary_group_id(), "name": u.name().to_string_lossy(),
                "groups": uzers::get_user_groups(name, u.primary_group_id()).map(|g| g.iter().map(|x| x.gid()).collect::<Vec<_>>())})
            }
            None => json!({"none": "no such account, or an error"}),
        }
    };
    println!("{v}");
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a[0] == "child" {
        return child(&a[1], &a[2]);
    }
    let lib = a.get(1).map_or("uzers", String::as_str);
    let deadline = Duration::from_millis(a.get(2).map_or(5000, |d| d.parse().unwrap()));
    let mut cmd = if lib == "getent" {
        let mut c = Command::new("/usr/bin/getent");
        c.args(["passwd", &a[0]]);
        c
    } else {
        let mut c = Command::new("/proc/self/exe");
        c.args(["child", &a[0], lib]);
        c
    };
    let t = Instant::now();
    let mut p = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let mut killed = false;
    let status = loop {
        if let Some(s) = p.try_wait().unwrap() {
            break s;
        }
        if !killed && t.elapsed() >= deadline {
            let group = rustix::process::Pid::from_child(&p);
            rustix::process::kill_process_group(group, rustix::process::Signal::KILL).unwrap();
            killed = true;
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    let mut out = String::new();
    p.stdout.take().unwrap().read_to_string(&mut out).unwrap();
    println!(
        "{:>5} ms killed={killed} {status} {}",
        t.elapsed().as_millis(),
        out.trim()
    );
}
