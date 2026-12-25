//! Stand-in for the launch helper: builds the property list of a session
//! unit and sends it through StartTransientUnit. Usage:
//!   launch start user=U handle=H gen=N [pam=NAME] [type=exec] [nnp=1] [net=deny] [deny=1]
//!          [xdg=PATH] [cpu=PERCENT weight=N high=BYTES max=BYTES tasks=N] [plan=FILE]
//!          [exec=PATH,ARG,...] [deadline=SECONDS]
//!   launch stop UNIT [GRACE_SECONDS] | list
use std::collections::HashMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, chown};
use std::time::{Duration, Instant};
use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

type Unit8 = (
    String,
    String,
    String,
    String,
    String,
    String,
    OwnedObjectPath,
    u32,
    String,
    OwnedObjectPath,
);
const SYSTEMD: &str = "org.freedesktop.systemd1";

fn prop(
    c: &Connection,
    path: &OwnedObjectPath,
    iface: &str,
    name: &str,
) -> zbus::Result<OwnedValue> {
    Proxy::new(c, SYSTEMD, path.as_ref(), format!("{SYSTEMD}.{iface}"))?.get_property(name)
}
fn text(c: &Connection, path: &OwnedObjectPath, iface: &str, name: &str) -> String {
    match prop(c, path, iface, name) {
        Ok(v) => String::try_from(v.clone()).unwrap_or_else(|_| format!("{v:?}")),
        Err(e) => format!("<{e}>"),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let c = Connection::system()?;
    let m = Proxy::new(
        &c,
        SYSTEMD,
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )?;
    match args.first().map(String::as_str) {
        Some("start") => start(&c, &m, &args[1..]),
        Some("stop") => stop(&c, &m, &args[1], args.get(2).and_then(|g| g.parse().ok())),
        Some("list") => {
            let units: Vec<Unit8> = m.call(
                "ListUnitsByPatterns",
                &(Vec::<&str>::new(), vec!["openseat-studio-s-*"]),
            )?;
            for u in units {
                let inv = prop(&c, &u.6, "Unit", "InvocationID")
                    .ok()
                    .and_then(|v| Vec::<u8>::try_from(v).ok())
                    .unwrap_or_default();
                let inv: String = inv.iter().map(|b| format!("{b:02x}")).collect();
                println!(
                    "{} {}/{} user={} cgroup={} invocation={inv}",
                    u.0,
                    u.3,
                    u.4,
                    text(&c, &u.6, "Service", "User"),
                    text(&c, &u.6, "Service", "ControlGroup")
                );
            }
            Ok(())
        }
        _ => Err("usage".into()),
    }
}

fn start(c: &Connection, m: &Proxy<'_>, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let o: HashMap<&str, &str> = args.iter().filter_map(|a| a.split_once('=')).collect();
    let (handle, generation) = (o["handle"], o["gen"]);
    let user = uzers::get_user_by_name(o["user"]).ok_or("no such account")?;
    let uid = user.uid();
    let gid = user.primary_group_id();
    let name = user.name().to_string_lossy().into_owned();
    use uzers::os::unix::UserExt;
    let home = user.home_dir().display().to_string();
    let primary = uzers::get_group_by_gid(gid)
        .ok_or("primary group has no name")?
        .name()
        .to_string_lossy()
        .into_owned();
    let groups: Vec<String> = uzers::get_user_groups(&name, gid)
        .ok_or("groups")?
        .iter()
        .filter(|g| g.gid() != gid)
        .map(|g| g.name().to_string_lossy().into_owned())
        .collect();
    let object = format!("{handle}-g{generation}");
    let unit = format!("openseat-studio-s-{object}.service");
    let rt = format!("/run/openseat-studio/s/{object}");
    DirBuilder::new().mode(0o700).create(&rt)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(format!("{rt}/bootstrap.tmp"))?;
    f.write_all(b"{\"dummy\":\"bootstrap\"}")?;
    chown(format!("{rt}/bootstrap.tmp"), Some(uid), Some(gid))?;
    fs::rename(
        format!("{rt}/bootstrap.tmp"),
        format!("{rt}/bootstrap.json"),
    )?;
    if let Some(p) = o.get("plan") {
        fs::copy(p, format!("{rt}/plan.sh"))?;
        chown(format!("{rt}/plan.sh"), Some(uid), Some(gid))?;
    }
    chown(&rt, Some(uid), Some(gid))?;
    let xdg = o
        .get("xdg")
        .map(|s| s.to_string())
        .unwrap_or(format!("/run/user/{uid}"));
    let env: Vec<String> = [
        ("HOME", home.as_str()),
        ("USER", &name),
        ("LOGNAME", &name),
        ("SHELL", &user.shell().display().to_string()),
        (
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        ),
        ("LANG", "C.UTF-8"),
        ("XDG_RUNTIME_DIR", &xdg),
        (
            "OPENSEAT_STUDIO_AGENT_BOOTSTRAP",
            &format!("{rt}/bootstrap.json"),
        ),
        ("OPENSEAT_STUDIO_RUNTIME_DIR", &rt),
        ("OPENSEAT_STUDIO_SESSION_ID", "probe"),
        ("OPENSEAT_STUDIO_GENERATION", generation),
    ]
    .iter()
    .map(|(k, v)| format!("{k}={v}"))
    .collect();
    let exec: Vec<String> = o
        .get("exec")
        .map(|e| e.split(',').map(String::from).collect())
        .unwrap_or(vec![
            "/usr/lib/openseat-studio/openseat-studio-agent".into(),
        ]);
    let ident = format!("openseat-studio-s-{object}");
    let mut p: Vec<(&str, Value)> = vec![
        ("User", name.as_str().into()),
        ("Group", primary.as_str().into()),
        ("SupplementaryGroups", groups.clone().into()),
        (
            "ExecStart",
            Value::from(vec![(exec[0].clone(), exec.clone(), false)]),
        ),
        ("WorkingDirectory", home.as_str().into()),
        ("Environment", env.into()),
        ("UMask", 0o022u32.into()),
        ("LimitNOFILESoft", 8192u64.into()),
        ("LimitNOFILE", 65536u64.into()),
        ("AmbientCapabilities", 0u64.into()),
        ("NoNewPrivileges", o.contains_key("nnp").into()),
        ("KillMode", "control-group".into()),
        ("TimeoutStopUSec", 35_000_000u64.into()),
        ("SendSIGKILL", true.into()),
        ("CollectMode", "inactive".into()),
        ("RemainAfterExit", false.into()),
        ("OOMPolicy", "continue".into()),
        ("Restart", "no".into()),
        ("Slice", "openseat-studio.slice".into()),
        ("Delegate", false.into()),
        ("StandardOutput", "journal".into()),
        ("StandardError", "journal".into()),
        ("SyslogIdentifier", ident.as_str().into()),
    ];
    if let Some(t) = o.get("type") {
        p.push(("Type", (*t).into()));
    }
    if let Some(n) = o.get("pam") {
        p.push(("PAMName", (*n).into()));
    }
    if o.get("net") == Some(&"deny") {
        p.push(("PrivateNetwork", true.into()));
    }
    if o.contains_key("deny") {
        p.push(("IPAddressDeny", metadata().into()));
    }
    let num = |k: &str| o.get(k).map(|v| v.parse::<u64>().unwrap_or(u64::MAX));
    if let Some(v) = num("cpu") {
        p.push(("CPUQuotaPerSecUSec", v.saturating_mul(10_000).into()));
    }
    for (k, n) in [
        ("weight", "CPUWeight"),
        ("high", "MemoryHigh"),
        ("max", "MemoryMax"),
        ("tasks", "TasksMax"),
    ] {
        if let Some(v) = num(k) {
            p.push((n, v.into()));
        }
    }
    if o.contains_key("max") {
        p.push(("MemorySwapMax", 0u64.into()));
    }
    let t = Instant::now();
    let _job: OwnedObjectPath = m.call(
        "StartTransientUnit",
        &(
            &unit,
            "fail",
            p,
            Vec::<(String, Vec<(String, Value)>)>::new(),
        ),
    )?;
    let deadline = Duration::from_secs(o.get("deadline").map_or(45, |d| d.parse().unwrap_or(45)));
    let mut last = String::new();
    loop {
        // LoadUnit and not GetUnit: a collected unit must read as inactive.
        let path: OwnedObjectPath = m.call("LoadUnit", &(&unit,))?;
        let state = format!(
            "{}/{} result={}",
            text(c, &path, "Unit", "ActiveState"),
            text(c, &path, "Unit", "SubState"),
            text(c, &path, "Service", "Result")
        );
        if state != last {
            println!("{:>6} ms {state}", t.elapsed().as_millis());
            last = state.clone();
        }
        let done = state.starts_with("active/")
            || state.starts_with("failed/")
            || state.starts_with("inactive/");
        if done || t.elapsed() > deadline {
            println!("unit={unit} groups={groups:?} within_deadline={done}");
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Link-local ranges and metadata addresses as (family, address, prefix).
fn metadata() -> Vec<(i32, Vec<u8>, u32)> {
    let four = |a: [u8; 4], n| (2, a.to_vec(), n);
    let six = |a: &str, n| {
        (
            10,
            a.parse::<std::net::Ipv6Addr>().unwrap().octets().to_vec(),
            n,
        )
    };
    vec![
        four([169, 254, 0, 0], 16),
        six("fe80::", 10),
        six("fd00:ec2::254", 128),
        six("fd00:ec2::23", 128),
        four([168, 63, 129, 16], 32),
        four([100, 100, 100, 200], 32),
    ]
}

fn stop(
    c: &Connection,
    m: &Proxy<'_>,
    unit: &str,
    grace: Option<u64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut grace = grace.map(Duration::from_secs);
    let path: OwnedObjectPath = m.call("GetUnit", &(unit,))?;
    let cg = text(c, &path, "Service", "ControlGroup");
    let t = Instant::now();
    let _: OwnedObjectPath = m.call("StopUnit", &(unit, "replace"))?;
    while t.elapsed() < Duration::from_secs(40) {
        let procs =
            fs::read_to_string(format!("/sys/fs/cgroup{cg}/cgroup.procs")).unwrap_or_default();
        if !cg.is_empty() && procs.is_empty() {
            println!("empty after {} ms: {cg}", t.elapsed().as_millis());
            return Ok(());
        }
        if grace.is_some_and(|g| t.elapsed() >= g) {
            println!(
                "grace over after {} ms, KillUnit SIGKILL",
                t.elapsed().as_millis()
            );
            m.call::<_, _, ()>("KillUnit", &(unit, "all", 9i32))?;
            grace = None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err("processes left after 40 s".into())
}
