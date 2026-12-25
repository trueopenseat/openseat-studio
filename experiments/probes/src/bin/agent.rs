//! Stand-in for the session agent: reports what it was given, starts
//! `plan.sh` of the runtime directory as the product, and stays.
use serde_json::json;
use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use std::time::Duration;
use std::{env, fs, thread};

fn main() {
    let first = studio_host_probes::facts("self");
    let rt = env::var("OPENSEAT_STUDIO_RUNTIME_DIR").expect("runtime dir");
    let vars: BTreeMap<String, String> = env::vars().collect();
    let home = env::var("HOME").unwrap_or_default();
    let touch = format!("{home}/.probe-{}", std::process::id());
    let home_write = fs::write(&touch, "x")
        .map(|_| "ok".to_string())
        .unwrap_or_else(|e| e.to_string());
    let _ = fs::remove_file(&touch);
    let xdg = env::var("XDG_RUNTIME_DIR").unwrap_or_default();
    let xdg_state = fs::metadata(&xdg)
        .map(|_| "exists".to_string())
        .unwrap_or_else(|e| e.to_string());
    let boot = fs::read_to_string(env::var("OPENSEAT_STUDIO_AGENT_BOOTSTRAP").unwrap_or_default())
        .map(|s| format!("{} bytes", s.len()))
        .unwrap_or_else(|e| e.to_string());
    let write = |later: serde_json::Value| {
        let v = json!({"pid": std::process::id(), "argv": env::args().collect::<Vec<_>>(), "env": vars,
            "cwd": env::current_dir().map(|p| p.display().to_string()).unwrap_or_default(),
            "home_write": home_write, "xdg_runtime_dir": xdg_state, "bootstrap": boot,
            "at_start": first, "cgroup_after_3s": later});
        fs::write(
            format!("{rt}/report.json"),
            serde_json::to_string_pretty(&v).unwrap(),
        )
        .expect("report");
    };
    write(json!(null));
    println!("agent stand-in started, pid {}", std::process::id());
    let plan = format!("{rt}/plan.sh");
    let mut product = fs::metadata(&plan).is_ok().then(|| {
        let log = fs::File::create(format!("{rt}/product.log")).expect("log");
        Command::new("/bin/sh")
            .arg(&plan)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("product")
    });
    thread::sleep(Duration::from_secs(3));
    write(studio_host_probes::facts("self")["cgroup"].clone());
    loop {
        if let Some(p) = &mut product
            && let Ok(Some(s)) = p.try_wait()
        {
            println!("product ended: {s}");
            product = None;
        }
        thread::sleep(Duration::from_millis(500));
    }
}
