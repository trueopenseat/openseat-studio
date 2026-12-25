//! Facts that more than one probe reports about a process.
use serde_json::{Value, json};
use std::fs;

/// Identity, capabilities, descriptors, limits and control group of a
/// process, read from /proc.
pub fn facts(pid: &str) -> Value {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let mut m = serde_json::Map::new();
    for line in status.lines() {
        if let Some((k, v)) = line.split_once(':')
            && matches!(
                k,
                "Uid"
                    | "Gid"
                    | "Groups"
                    | "CapInh"
                    | "CapPrm"
                    | "CapEff"
                    | "CapBnd"
                    | "CapAmb"
                    | "NoNewPrivs"
                    | "Seccomp"
                    | "Umask"
                    | "Threads"
            )
        {
            m.insert(
                k.into(),
                json!(v.split_whitespace().collect::<Vec<_>>().join(" ")),
            );
        }
    }
    let limits = fs::read_to_string(format!("/proc/{pid}/limits")).unwrap_or_default();
    if let Some(l) = limits.lines().find(|l| l.starts_with("Max open files")) {
        m.insert(
            "NOFILE".into(),
            json!(
                l.split_whitespace()
                    .skip(3)
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(":")
            ),
        );
    }
    let one = |f: &str| {
        fs::read_to_string(format!("/proc/{pid}/{f}"))
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    m.insert("cgroup".into(), json!(one("cgroup")));
    m.insert("loginuid".into(), json!(one("loginuid")));
    let mut fds = Vec::new();
    if let Ok(dir) = fs::read_dir(format!("/proc/{pid}/fd")) {
        for e in dir.flatten() {
            let to = fs::read_link(e.path())
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            // The descriptor of this listing itself is not a finding.
            if !to.ends_with("/fd") {
                fds.push(format!("{}={}", e.file_name().to_string_lossy(), to));
            }
        }
    }
    fds.sort();
    m.insert("fds".into(), json!(fds));
    Value::Object(m)
}
