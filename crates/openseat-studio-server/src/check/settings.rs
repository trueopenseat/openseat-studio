//! The probes of the file itself, of the host around it, of the sign-in, of
//! the session types and of the operation: CHK-CFG, CHK-SIGN, CHK-STYP and
//! CHK-OPS.

use super::report::{Area, Probe, with_code};
use super::{Surroundings, pam};
use crate::api::description;
use crate::catalogue::Catalogue;
use crate::catalogue::products::Installed;
use crate::catalogue::{serves, shares_loopback};
use crate::keys;
use openseat_studio_proxy::ladder::Certificate;
use openseat_studio_store::Address;
use openseat_studio_store::model::Page;
use openseat_studio_types::config::{Config, OidcMode, Tls, check_secret_file};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::identity::{LookupAnswer, SignInMethod};
use openseat_studio_types::launcher::{BackendKind, ProbeOutcome};
use openseat_studio_types::ops;
use openseat_studio_types::session_type::{Signal, is_defined};
use openseat_studio_types::time::Timestamp;
use openseat_studio_types::units::Duration as Span;
use rustix::fs::Access;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

/// A certificate that ends sooner is worth a warning.
const SOON: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// How long the collector may take to accept a connection.
const COLLECTOR_LIMIT: Duration = Duration::from_secs(5);
/// The shortest time that audit events may be kept.
const SHORTEST_AUDIT: Duration = Duration::from_secs(30 * 24 * 60 * 60);

pub(super) async fn probes(
    config: &Config,
    around: &Surroundings,
    external: bool,
    out: &mut Vec<Probe>,
) {
    out.push(secrets(config, around.uid));
    out.push(unsafe_settings(config));
    out.push(health_listener(config, listener(config)));
    out.push(tls(config, around.clock.now()));
    out.push(same_keys(config, around, directories(config, around)).await);
    out.push(store(config, around).await);
    out.extend(collector(config, external).await);
    out.push(telemetry(config));
    sign_in(config, around, external, out).await;
    out.push(mapping(config, around).await);
    out.push(first_administrator(config, around).await);
    out.push(definitions(around));
    out.push(installed(config, around).await);
    out.extend(images(config));
    out.push(Probe::ok(
        "CHK-STYP-03",
        Area::SessionTypes,
        format!(
            "presets: {} presets and {} profiles resolve",
            config.presets.len(),
            config.profiles.len()
        ),
    ));
    // What the agent reads of its session stands in the one hierarchy.
    let tells = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
    out.push(idle_policy(config, &around.catalogue, tells));
    out.push(unused_keys(config, schema(config, around).await));
    out.push(retention(config));
    let (store, now) = (&around.store, around.clock.now());
    out.push(crate::backup::probe(config, store, around.uid, now).await);
    out.push(surfaces(&description::document()));
}

fn secrets(config: &Config, uid: u32) -> Probe {
    const ID: &str = "CHK-CFG-02";
    let mut good = Vec::new();
    let mut wrong = Vec::new();
    for (key, file) in config.secret_files() {
        match check_secret_file(key, file, uid) {
            Ok(()) => good.push(format!("secret {key}: ok")),
            Err(error) => wrong.push(format!("secret {key}: {}", with_code(&error))),
        }
    }
    let mut probe = Probe::ok(ID, Area::Secrets, "no secret file configured");
    if !wrong.is_empty() {
        probe = Probe::problem(
            ID,
            Area::Secrets,
            "",
            "make each file, give it to the account of the server and set its mode to 0600",
        );
        probe.lines = wrong;
    } else if !good.is_empty() {
        probe.lines = good;
    }
    probe
}

fn unsafe_settings(config: &Config) -> Probe {
    const ID: &str = "CHK-CFG-03";
    // The setting of [content] is told by a probe of its own.
    let on: Vec<String> = config
        .warnings()
        .into_iter()
        .filter(|w| w.starts_with("server.") || w.starts_with("auth."))
        .map(str::to_owned)
        .collect();
    if on.is_empty() {
        return Probe::ok(ID, Area::Settings, "unsafe settings: none");
    }
    let mut probe = Probe::warning(ID, Area::Settings, "");
    probe.lines = on;
    probe
}

/// What stands at an address.
enum Port {
    Free,
    Taken,
    /// This host does not have the address.
    Foreign,
    Unknown(std::io::Error),
}

fn listener(config: &Config) -> Probe {
    const ID: &str = "CHK-CFG-04";
    let address = config.server.listen;
    let held = || held_address(&config.server.data_dir) == Some(address);
    let state = match TcpListener::bind(address) {
        Ok(_) => Port::Free,
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Port::Taken,
        Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => Port::Foreign,
        // `check` has not the right of the unit to bind a low port. The
        // kernel tells what listens there.
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => match is_listened(address) {
            Some(true) => Port::Taken,
            Some(false) => Port::Free,
            None => Port::Unknown(e),
        },
        Err(e) => Port::Unknown(e),
    };
    match state {
        Port::Free => Probe::ok(ID, Area::Listener, format!("{address}: free")),
        Port::Taken if held() => Probe::ok(
            ID,
            Area::Listener,
            format!("{address}: held by the running Studio"),
        ),
        Port::Taken => Probe::problem(
            ID,
            Area::Listener,
            format!(
                "{address}: another program listens there ({})",
                ErrorCode::ListenerAddressInUse
            ),
            "stop that program, or give server.listen another address",
        ),
        Port::Foreign => Probe::problem(
            ID,
            Area::Listener,
            format!(
                "{address}: this host does not have the address ({})",
                ErrorCode::ConfigBadValue
            ),
            "give server.listen an address of this host, or 0.0.0.0 for all of them",
        ),
        Port::Unknown(error) => Probe::not_run(
            ID,
            Area::Listener,
            format!("{address}: {error}"),
            "run the command as the account of the server",
        ),
    }
}

/// How often the list of locks is read before a lock counts as not held.
const LOOKS: usize = 20;

/// The address that a running server has written into its lock file. The lock
/// is looked up and never taken, so a server that starts now is not in its way
/// (CFG-09).
fn held_address(data_dir: &Path) -> Option<SocketAddr> {
    is_locked(data_dir).then(|| {
        let file = data_dir.join("serve.lock");
        std::fs::read_to_string(file).ok()?.trim().parse().ok()
    })?
}

fn is_locked(data_dir: &Path) -> bool {
    let Ok(file) = std::fs::metadata(data_dir.join("serve.lock")) else {
        return false;
    };
    // The kernel gives the list page by page, and an entry moves past the
    // border of a page when other programs release their locks between two of
    // them. So one look that finds nothing says little on a busy host.
    (0..LOOKS).any(|_| {
        std::fs::read_to_string("/proc/locks").is_ok_and(|locks| holds_lock(&locks, file.ino()))
    })
}

/// The port of the health listener, where another program has it. It is not
/// taken for a moment as the other is: a server that starts now needs it.
fn health_listener(config: &Config, mut probe: Probe) -> Probe {
    let address = config.server.health_listen;
    if is_listened(address) == Some(true) && !is_locked(&config.server.data_dir) {
        let line = format!(
            "{address}: another program listens there ({})",
            ErrorCode::ListenerAddressInUse
        );
        if probe.outcome == ProbeOutcome::Problem {
            return probe.and(line);
        }
        probe = Probe::problem(
            "CHK-CFG-04",
            Area::Listener,
            line,
            "stop that program, or give server.health_listen another address",
        );
    }
    probe
}

/// Whether a line of `/proc/locks` is a lock on the inode. The device in it is
/// not the one that `stat` gives on every file system, so it is not compared.
fn holds_lock(locks: &str, inode: u64) -> bool {
    locks.lines().any(|line| {
        let mut words = line.split_whitespace().skip(1);
        words.next() == Some("FLOCK")
            && words
                .nth(3)
                .and_then(|place| place.rsplit(':').next())
                .is_some_and(|i| i.parse() == Ok(inode))
    })
}

fn is_listened(address: SocketAddr) -> Option<bool> {
    let v4 = std::fs::read_to_string("/proc/net/tcp").ok()?;
    // A host without IPv6 has no such file.
    let v6 = std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default();
    Some(
        v4.lines()
            .chain(v6.lines())
            .filter_map(listening)
            .any(|other| covers(other, address)),
    )
}

/// The address of a line of `/proc/net/tcp` or `tcp6` that is a listener.
fn listening(line: &str) -> Option<SocketAddr> {
    const LISTEN: &str = "0A";
    let mut words = line.split_whitespace().skip(1);
    let (address, port) = words.next()?.split_once(':')?;
    if words.nth(1)? != LISTEN {
        return None;
    }
    // Each 32 bits are printed as a number of this host's byte order.
    let mut bytes = Vec::new();
    for at in (0..address.len()).step_by(8) {
        let word = u32::from_str_radix(address.get(at..at + 8)?, 16).ok()?;
        bytes.extend(word.to_ne_bytes());
    }
    let ip = if let Ok(v4) = <[u8; 4]>::try_from(bytes.as_slice()) {
        IpAddr::from(v4)
    } else {
        IpAddr::from(<[u8; 16]>::try_from(bytes.as_slice()).ok()?)
    };
    Some(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?))
}

/// Whether two listeners would be in each other's way.
fn covers(a: SocketAddr, b: SocketAddr) -> bool {
    let (x, y) = (a.ip().to_canonical(), b.ip().to_canonical());
    let all = |ip: IpAddr, other: IpAddr| {
        ip == IpAddr::from(Ipv6Addr::UNSPECIFIED)
            || (ip == IpAddr::from(Ipv4Addr::UNSPECIFIED) && other.is_ipv4())
    };
    a.port() == b.port() && (x == y || all(x, y) || all(y, x))
}

fn tls(config: &Config, now: Timestamp) -> Probe {
    const ID: &str = "CHK-CFG-05";
    let Some(files) = &config.server.tls else {
        return Probe::ok(ID, Area::Tls, "TLS: not configured");
    };
    let host = &config.server.host;
    let mut probe = certificate(
        ID,
        Area::Tls,
        "server",
        files,
        now,
        &format!("TLS: certificate for {host}"),
        |c| c.names(host),
        host,
    );
    let (listen, public) = (config.server.listen.port(), config.server.public_port);
    if listen != public && !probe.counts_as_problem() {
        let line = format!(
            "TLS: the Studio has the certificate itself, but server.listen has the port {listen} and server.public_port is {public}"
        );
        // A warning of the date stays beside it, and a good date is no news.
        let mut warning = Probe::warning(ID, Area::Tls, line);
        if probe.outcome == openseat_studio_types::launcher::ProbeOutcome::Warning {
            warning.lines.append(&mut probe.lines);
        }
        probe = warning;
    }
    probe
}

/// Judges a certificate and its key.
#[allow(clippy::too_many_arguments)] // The two callers differ in all of them.
pub(super) fn certificate(
    id: &str,
    area: Area,
    section: &str,
    files: &Tls,
    now: Timestamp,
    line: &str,
    good_for: impl Fn(&Certificate) -> bool,
    names: &str,
) -> Probe {
    let cert = format!("{section}.tls_cert");
    let wrong = |what: String, fix: String| {
        Probe::problem(
            id,
            area,
            format!("{line}: {what} ({})", ErrorCode::ConfigBadValue),
            fix,
        )
    };
    let read = match Certificate::read(&files.cert) {
        Ok(read) => read,
        Err(why) => {
            return wrong(
                format!("the file of {cert} {why}"),
                format!("put the certificate chain in PEM form into the file of {cert}"),
            );
        }
    };
    if let Err(why) = key_fits(files) {
        return wrong(
            format!("the file of {section}.tls_key_file {why}"),
            format!("put the private key of {cert} in PEM form into that file"),
        );
    }
    if !good_for(&read) {
        return wrong(
            format!("the certificate does not name {names}"),
            format!("get a certificate for {names}"),
        );
    }
    if now < read.not_before {
        return wrong(
            format!(
                "the certificate is not valid before {}",
                day(read.not_before)
            ),
            "correct the clock of this host, or get another certificate".into(),
        );
    }
    let until = day(read.not_after);
    if now > read.not_after {
        return wrong(
            format!("the certificate has expired on {until}"),
            "get a new certificate and restart the server".into(),
        );
    }
    let line = format!("{line} valid until {until}");
    if now.plus(SOON) > read.not_after {
        Probe::warning(id, area, format!("{line}, which is less than 30 days away"))
    } else {
        Probe::ok(id, area, line)
    }
}

/// The date of a time.
fn day(at: Timestamp) -> String {
    let mut text = at.to_string();
    text.truncate(10);
    text
}

// Deprecated for its lack of post-quantum key exchange, which signs nothing.
// The stack names this provider.
#[allow(deprecated)]
fn key_fits(files: &Tls) -> Result<(), &'static str> {
    use rustls::pki_types::CertificateDer;
    let key = PrivateKeyDer::from_pem_file(&files.key_file)
        .map_err(|_| "holds no private key in PEM form")?;
    let key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|_| "holds a key of a kind that is not supported")?;
    let chain = CertificateDer::from_pem_file(&files.cert).map_err(|_| "has no certificate")?;
    rustls::sign::CertifiedKey::new(vec![chain], key)
        .keys_match()
        .map_err(|_| "does not belong to the certificate")
}

/// Whether this process may make something in the nearest directory above a
/// path that exists.
fn can_be_made(path: &Path) -> bool {
    path.ancestors()
        .skip(1)
        .find(|p| p.exists())
        .is_some_and(|p| may(p, Access::WRITE_OK | Access::EXEC_OK))
}

fn may(path: &Path, access: Access) -> bool {
    rustix::fs::access(path, access).is_ok()
}

fn directories(config: &Config, around: &Surroundings) -> Probe {
    const ID: &str = "CHK-CFG-06";
    let mut good = Vec::new();
    let mut wrong = Vec::new();
    for path in [&config.server.data_dir, &config.server.keys_dir] {
        let shown = path.display();
        let what = match std::fs::metadata(path) {
            Ok(m) if !m.is_dir() => "is no directory",
            Ok(m) if m.uid() != around.uid => {
                "belongs to another account than the one that runs check"
            }
            Ok(m) if m.mode() & 0o777 != 0o700 => "has not the mode 0700",
            Ok(_) => {
                good.push(format!("directory {shown}: ok"));
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && can_be_made(path) => {
                good.push(format!("directory {shown}: will be created at first start"));
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                "is missing, and this account may not make it"
            }
            Err(_) => "cannot be looked at",
        };
        wrong.push(format!(
            "directory {shown}: {what} ({})",
            ErrorCode::ConfigBadValue
        ));
    }
    if wrong.is_empty()
        && let Err(error) = keys::check(config, has_store(config, around))
    {
        let mut probe = Probe::problem(
            ID,
            Area::Directories,
            "",
            "put the key files back that this installation was made with, each with the mode 0600",
        );
        probe.lines = vec![format!("keys: {} ({})", error.message, error.code)];
        return probe;
    }
    if wrong.is_empty() {
        // The directories of the sessions are on a host, and a pod has none.
        let of_host = |k| matches!(k, BackendKind::Systemd | BackendKind::Container);
        if !config.backends.iter().any(|b| of_host(b.kind)) {
            let mut probe = Probe::ok(ID, Area::Directories, "");
            probe.lines = good;
            return probe;
        }
        return match around.runtime.look() {
            Ok(line) => {
                good.push(line);
                let mut probe = Probe::ok(ID, Area::Directories, "");
                probe.lines = good;
                probe
            }
            Err((line, fix)) => Probe::problem(
                ID,
                Area::Directories,
                format!("{line} ({})", ErrorCode::ConfigBadValue),
                fix,
            ),
        };
    }
    let mut probe = Probe::problem(
        ID,
        Area::Directories,
        "",
        "make each directory with the mode 0700 for the account of the server, and run check as that account",
    );
    probe.lines = wrong;
    probe
}

/// Adds to what is said of the keys whether they are those of the store.
async fn same_keys(config: &Config, around: &Surroundings, probe: Probe) -> Probe {
    let Ok(Some(store)) = &around.store else {
        return probe;
    };
    if probe.outcome != ProbeOutcome::Ok {
        return probe;
    }
    let agreed = match keys::Own::read(config) {
        Ok(own) => own.agree(&**store).await,
        Err(error) => Err(error),
    };
    match agreed {
        // The store is told about by a probe of its own.
        Err(error) if error.code != ErrorCode::StoreUnavailable => Probe::problem(
            "CHK-CFG-06",
            Area::Directories,
            format!("keys: {} ({})", error.message, error.code),
            "copy the key files of the server that made the store, each with the mode 0600",
        ),
        _ => probe,
    }
}

/// Whether there is a store, for what is said of the keys. Of a database that
/// does not answer nothing is known, and a probe of its own says so.
fn has_store(config: &Config, around: &Surroundings) -> bool {
    match config.store.url_file {
        Some(_) => matches!(around.store, Ok(Some(_))),
        None => config.store.path.try_exists().unwrap_or(true),
    }
}

/// CHK-CFG-07 for a database that a server reaches over a socket.
async fn database(file: &Path, around: &Surroundings) -> Probe {
    const ID: &str = "CHK-CFG-07";
    let refused = |error: &Error| {
        // The usual sentence says less than what was tried.
        let what = if error.message == ErrorCode::StoreUnavailable.title() {
            format!(
                "the database did not accept a connection ({})",
                ErrorCode::StoreUnavailable
            )
        } else {
            with_code(error)
        };
        Probe::problem(
            ID,
            Area::Store,
            format!("store postgres: {what}"),
            "start the database, or correct the address in the file that store.url_file names",
        )
    };
    let line = match &around.store {
        Ok(None) => "store postgres: will be created at first start",
        Ok(Some(store)) => match store.facts().await {
            Ok(_) => "store postgres: reachable and writable",
            Err(error) => return refused(&error),
        },
        Err(error) => return refused(error),
    };
    match Address::read(file).ok().and_then(|a| a.warning()) {
        Some(weak) => Probe::warning(ID, Area::Store, line).and(weak),
        None => Probe::ok(ID, Area::Store, line),
    }
}

async fn store(config: &Config, around: &Surroundings) -> Probe {
    const ID: &str = "CHK-CFG-07";
    if let Some(file) = &config.store.url_file {
        return database(file, around).await;
    }
    let path = &config.store.path;
    let fix = "give the file of store.path and its directory to the account of the server";
    let unavailable = |what: &str| {
        Probe::problem(
            ID,
            Area::Store,
            format!("store sqlite: {what} ({})", ErrorCode::StoreUnavailable),
            fix,
        )
    };
    let facts = match &around.store {
        Ok(None) if can_be_made(path) => {
            return Probe::ok(
                ID,
                Area::Store,
                "store sqlite: will be created at first start",
            );
        }
        Ok(None) => return unavailable("it is missing, and this account may not make it"),
        Ok(Some(store)) => store.facts().await,
        Err(error) => Err(error.clone()),
    };
    if facts.is_err() {
        return unavailable("the file cannot be read as a database of the Studio");
    }
    let dir = path.parent().unwrap_or(path);
    if may(path, Access::WRITE_OK) && may(dir, Access::WRITE_OK | Access::EXEC_OK) {
        Probe::ok(ID, Area::Store, "store sqlite: reachable and writable")
    } else {
        unavailable("this account may not write to it")
    }
}

/// The settings of `[auth]` and `[identity]`. Their ranges are judged when the
/// file is read, so a file that gets here is right.
async fn sign_in(config: &Config, around: &Surroundings, external: bool, out: &mut Vec<Probe>) {
    let (auth, identity) = (&config.auth, &config.identity);
    let mut ok = |id: &str, line: String| out.push(Probe::ok(id, Area::SignIn, line));
    let methods: Vec<_> = auth.methods.iter().map(|m| m.as_str()).collect();
    ok(
        "CHK-SIGN-01",
        format!("sign-in methods: {}", methods.join(", ")),
    );
    out.push(provider(config, external).await);
    out.push(pam::broker(config, around).await);
    out.push(pam::service_file(config, around));
    out.push(Probe::ok(
        "CHK-SIGN-05",
        Area::SignIn,
        "SAML: not configured",
    ));
    out.push(proxy(config));
    out.push(directory(config, external).await);
    let mut ok = |id: &str, line: String| out.push(Probe::ok(id, Area::SignIn, line));
    ok(
        "CHK-SIGN-08",
        format!(
            "sign-in limits: idle {}, at most {}, tokens {} of at most {}, {} per user",
            auth.session_idle,
            auth.session_max,
            auth.token_default_life,
            auth.token_max_life,
            auth.max_tokens_per_user
        ),
    );
    let proxies: Vec<String> = config
        .server
        .trusted_proxies
        .iter()
        .map(ToString::to_string)
        .collect();
    ok(
        "CHK-SIGN-09",
        format!(
            "device sign-in: {}, at most {} pending; throttle: {} free failures, delay up to {}, {} failures for each address; starts: at most 100 rows and 10 grants for each address; trusted proxies: {}",
            if auth.device_flow { "on" } else { "off" },
            auth.device_max_pending,
            auth.throttle_free_failures,
            auth.throttle_max_delay,
            auth.throttle_address_failures,
            if proxies.is_empty() {
                "none".into()
            } else {
                proxies.join(", ")
            }
        ),
    );
    out.push(pam::overlap(config, around).unwrap_or_else(|| {
        Probe::ok(
            "CHK-SIGN-10",
            Area::SignIn,
            format!(
                "identity names: lookup timeout {}, allocated uids {} to {}",
                identity.lookup_timeout, identity.allocated_uid_min, identity.allocated_uid_max
            ),
        )
    }));
}

/// The one probe that reaches the collector. Its address is not told, because
/// an operator can have put a secret into it. Without the flag it is in the
/// list of those that were not run, and nowhere else.
async fn collector(config: &Config, external: bool) -> Option<Probe> {
    const ID: &str = "CHK-CFG-08";
    let Some(endpoint) = &config.telemetry.otlp_endpoint else {
        let line = "telemetry: no collector configured";
        return Some(Probe::ok(ID, Area::Telemetry, line));
    };
    if !external {
        return None;
    }
    Some(if accepts(endpoint).await {
        let line = "telemetry: collector accepts a connection";
        Probe::ok(ID, Area::Telemetry, line)
    } else {
        Probe::not_run(
            ID,
            Area::Telemetry,
            "telemetry: the collector does not accept a connection",
            "see that this host reaches the address of telemetry.otlp_endpoint, and run the command again",
        )
    })
}

/// Whether something listens at the address. Nothing is sent.
async fn accepts(endpoint: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return false;
    };
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return false;
    };
    // The brackets of an IPv6 address belong to the URL.
    let host = host.trim_matches(['[', ']']);
    let connection = tokio::net::TcpStream::connect((host, port));
    let connection = tokio::time::timeout(COLLECTOR_LIMIT, connection).await;
    matches!(connection, Ok(Ok(_)))
}

fn telemetry(config: &Config) -> Probe {
    const ID: &str = "CHK-OPS-04";
    if let Err(error) = crate::telemetry::usable(config) {
        let fix = "correct telemetry.otlp_endpoint, or for https install the certificate authorities of the system";
        return Probe::refused(ID, Area::Operations, &error, fix);
    }
    let line = if config.telemetry.otlp_endpoint.is_none() {
        "telemetry: no collector configured, nothing exported".to_owned()
    } else {
        format!(
            "telemetry: endpoint set, protocol {}, semantic conventions {}",
            config.telemetry.protocol.as_str(),
            crate::telemetry::conventions()
        )
    };
    Probe::ok(ID, Area::Operations, line)
}

async fn provider(config: &Config, external: bool) -> Probe {
    const ID: &str = "CHK-SIGN-02";
    const FIX: &str = "correct [auth.oidc] by what the provider says of itself";
    let Some(oidc) = &config.auth.oidc else {
        return Probe::ok(ID, Area::SignIn, "OIDC: not configured");
    };
    if let Err(error) = openseat_studio_auth::client_secret(config) {
        let fix = "put the client secret that the provider gave into the file";
        return Probe::refused(ID, Area::SignIn, &error, fix);
    }
    let name = match &oidc.mode {
        OidcMode::Oidc { issuer } => format!("issuer {issuer}"),
        OidcMode::Oauth2 { token_url, .. } => format!("token URL {token_url}"),
    };
    let ok = Probe::ok(ID, Area::SignIn, format!("OIDC: {name} ok"));
    if !external {
        return ok;
    }
    match openseat_studio_auth::probe_provider(config).await {
        Ok(Ok(())) => ok,
        Ok(Err(failed)) => {
            let line = format!(
                "OIDC: {name}: {} ({})",
                failed.why,
                ErrorCode::IdentityDirectoryUnavailable
            );
            if failed.answered {
                Probe::problem(ID, Area::SignIn, line, FIX)
            } else {
                let fix = "see that this host reaches the provider, and run the command again";
                Probe::not_run(ID, Area::SignIn, line, fix)
            }
        }
        Err(error) => Probe::refused(ID, Area::SignIn, &error, FIX),
    }
}

/// CHK-SIGN-07.
async fn directory(config: &Config, external: bool) -> Probe {
    const ID: &str = "CHK-SIGN-07";
    const FIX: &str = "correct [auth.ldap] by what the directory needs";
    let Some(ldap) = &config.auth.ldap else {
        return Probe::ok(ID, Area::SignIn, "LDAP: not configured");
    };
    let checked = if external {
        openseat_studio_auth::probe_directory(config).await
    } else {
        openseat_studio_auth::check_directory(config).map(Ok)
    };
    match checked {
        Ok(Ok(())) => Probe::ok(ID, Area::SignIn, format!("LDAP: {} ok", ldap.host)),
        Ok(Err(failed)) => {
            let code = ErrorCode::IdentityDirectoryUnavailable;
            let line = format!("LDAP: {}: {} ({code})", ldap.host, failed.why);
            if failed.answered {
                Probe::problem(ID, Area::SignIn, line, FIX)
            } else {
                let fix = "see that this host reaches the directory and trusts its certificate, and run the command again";
                Probe::not_run(ID, Area::SignIn, line, fix)
            }
        }
        Err(error) => Probe::refused(ID, Area::SignIn, &error, FIX),
    }
}

fn proxy(config: &Config) -> Probe {
    const ID: &str = "CHK-SIGN-06";
    if config.auth.header.is_none() {
        return Probe::ok(ID, Area::SignIn, "header sign-in: not configured");
    }
    match openseat_studio_auth::proxy_secret(config) {
        Ok(_) => Probe::ok(
            ID,
            Area::SignIn,
            format!(
                "header sign-in: {} trusted proxies, secret file ok",
                config.server.trusted_proxies.len()
            ),
        ),
        Err(error) => {
            let fix = "write a long random text into the file, and give the same to the proxy";
            Probe::refused(ID, Area::SignIn, &error, fix)
        }
    }
}

/// The probe that a problem of the file belongs to, by its key.
fn sign_in_probe(error: &Error) -> Option<&'static str> {
    let key = error.detail.get("key")?.as_str()?;
    let (table, name) = key.rsplit_once('.')?;
    let is_method = table.starts_with("auth.");
    Some(match key {
        "auth.methods" if error.message.contains("beside another") => "CHK-SIGN-06",
        "auth.methods" => "CHK-SIGN-01",
        // A rule of the method. What is no address is wrong for others too.
        "server.trusted_proxies" if error.message.contains("\"header\"") => "CHK-SIGN-06",
        _ if is_method && key.contains(".group_map") => "CHK-SIGN-12",
        _ if is_method && name.starts_with("posix_name_") => "CHK-SIGN-10",
        _ if key.starts_with("identity.mapping") => "CHK-SIGN-11",
        _ if table == "identity" => "CHK-SIGN-10",
        _ if is_method && error.code == ErrorCode::ConfigMissingKey => "CHK-SIGN-01",
        _ if table == "auth.oidc" => "CHK-SIGN-02",
        _ if table == "auth.header" => "CHK-SIGN-06",
        _ if table == "auth.pam" => "CHK-SIGN-03",
        _ if table == "auth.ldap" => "CHK-SIGN-07",
        _ => return None,
    })
}

/// The probes of the sign-in that problems of the file belong to. The first
/// probe of the report has every problem already, and these say what each
/// one of the sign-in is about.
pub(super) fn sign_in_problems(errors: &[Error]) -> Vec<Probe> {
    let mut found: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for error in errors {
        if let Some(id) = sign_in_probe(error) {
            found.entry(id).or_default().push(with_code(error));
        }
    }
    let probe = |(id, mut lines): (&str, Vec<String>)| {
        if id == "CHK-SIGN-01" {
            lines[0] = format!("sign-in methods: INVALID, {}", lines[0]);
        }
        let mut probe = Probe::problem(id, Area::SignIn, "", "correct the key at that line");
        probe.lines = lines;
        probe
    };
    found.into_iter().map(probe).collect()
}

async fn mapping(config: &Config, around: &Surroundings) -> Probe {
    const ID: &str = "CHK-SIGN-11";
    let entries = &config.identity.mapping;
    if entries.is_empty() {
        return Probe::ok(ID, Area::SignIn, "identity mapping: none");
    }
    // The subjects of each account.
    let mut accounts: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for entry in entries {
        accounts
            .entry(&entry.account)
            .or_default()
            .push(&entry.subject);
    }
    let (mut missing, mut unknown) = (Vec::new(), Vec::new());
    for account in accounts.keys() {
        match (around.lookup.lookup((*account).to_owned()).await).map(|r| r.answer) {
            Ok(LookupAnswer::Found(_)) => {}
            Ok(LookupAnswer::NotFound) => missing.push(*account),
            Ok(LookupAnswer::Failed) | Err(_) => unknown.push(*account),
        }
    }
    if !missing.is_empty() {
        return Probe::problem(
            ID,
            Area::SignIn,
            format!(
                "identity mapping: this host has no account {} ({})",
                missing.join(", "),
                ErrorCode::IdentityNoAccount
            ),
            "correct the account in [[identity.mapping]], or make the account",
        );
    }
    if !unknown.is_empty() {
        return Probe::not_run(
            ID,
            Area::SignIn,
            format!(
                "identity mapping: the name service gave no answer about {} ({})",
                unknown.join(", "),
                ErrorCode::IdentityDirectoryUnavailable
            ),
            "look at the name service of this host, and run the command again",
        );
    }
    let shared: Vec<String> = accounts
        .iter()
        .filter(|(_, subjects)| subjects.len() > 1)
        .map(|(account, subjects)| {
            format!(
                "identity mapping: {} have the one account {account}, which only the login identities of one person may",
                subjects.join(" and ")
            )
        })
        .collect();
    if shared.is_empty() {
        return Probe::ok(
            ID,
            Area::SignIn,
            format!("identity mapping: {} entries ok", entries.len()),
        );
    }
    let mut probe = Probe::warning(ID, Area::SignIn, "");
    probe.lines = shared;
    probe
}

/// How the first administrator can come in: a local one can always be added
/// at the command line.
async fn first_administrator(config: &Config, around: &Surroundings) -> Probe {
    const ID: &str = "CHK-SIGN-12";
    let auth = &config.auth;
    let entries: usize = auth
        .methods
        .iter()
        .filter_map(|method| auth.external(*method))
        .map(|people| people.administrator_groups.len())
        .sum();
    let way = if auth.lists(SignInMethod::Local) {
        "local user"
    } else if auth.maps_administrators() {
        "group map"
    } else if holds_administrator(around).await {
        "assignment"
    } else {
        return Probe::warning(
            ID,
            Area::SignIn,
            format!(
                "group maps: {entries} entries ok; first administrator: none can sign in yet, so add one with openseat-studio user add --admin, or map a group"
            ),
        );
    };
    Probe::ok(
        ID,
        Area::SignIn,
        format!("group maps: {entries} entries ok; first administrator: {way}"),
    )
}

/// Whether the store, where it can be read, has an enabled user who was given
/// the administrator role.
async fn holds_administrator(around: &Surroundings) -> bool {
    let Ok(Some(store)) = &around.store else {
        return false;
    };
    let mut after = None;
    loop {
        let page = Page { after, limit: 200 };
        let Ok(users) = store.users(None, Some(false), page).await else {
            return false;
        };
        if users.iter().any(|user| user.administrator) {
            return true;
        }
        let Some(last) = users.last() else {
            return false;
        };
        after = Some(last.name.clone());
    }
}

fn definitions(around: &Surroundings) -> Probe {
    const ID: &str = "CHK-STYP-01";
    let mut wrong: Vec<String> = Vec::new();
    let mut count = 0;
    let own = around.catalogue.definitions();
    // CHK-XTND-01 tells of the ones of the operator.
    for (_, definition) in own.filter(|(name, _)| is_defined(name)) {
        count += 1;
        wrong.extend(definition.err().map(with_code));
    }
    if wrong.is_empty() {
        return Probe::ok(
            ID,
            Area::SessionTypes,
            format!("session types: {count} definitions valid"),
        );
    }
    let mut probe = Probe::problem(
        ID,
        Area::SessionTypes,
        "",
        "install the package again, which puts its definition files back",
    );
    probe.lines = wrong;
    probe
}

/// The idle policy. `tells` says whether sessions of this host can tell their
/// processor time.
pub(super) fn idle_policy(config: &Config, catalogue: &Catalogue, tells: bool) -> Probe {
    const ID: &str = "CHK-STYP-05";
    let (all, lead) = (&config.idle, config.idle.warning_lead);
    let mut notes = Vec::new();
    // Each limit where it stands, and the types that an idle one is for.
    let mut limits = vec![
        ("idle.idle_timeout".to_owned(), all.idle_timeout),
        ("idle.max_lifetime".to_owned(), all.max_lifetime),
    ];
    let mut idle: BTreeSet<&str> = BTreeSet::new();
    if all.idle_timeout.is_some() {
        idle.extend(config.session_types.iter().map(String::as_str));
    }
    for preset in &config.presets {
        let at = |key| format!("the {key} of the preset {}", preset.name);
        limits.push((at("idle_timeout"), preset.idle_timeout));
        limits.push((at("max_lifetime"), preset.max_lifetime));
        if preset.idle_timeout.is_some() {
            idle.extend(preset.session_types.iter().map(String::as_str));
        }
    }
    for name in &config.session_types {
        let Some(own) = catalogue.idle(name) else {
            continue;
        };
        let at = |key| format!("the {key} of the session type {name}");
        limits.push((at("idle_timeout"), own.idle_timeout));
        limits.push((at("max_lifetime"), own.max_lifetime));
        if own.idle_timeout.is_some() {
            idle.insert(name);
        }
    }
    limits.retain(|(_, limit)| limit.is_some());
    if limits.is_empty() {
        return Probe::ok(ID, Area::SessionTypes, "idle policy: off");
    }
    for (name, limit) in &limits {
        if let Some(limit) = limit
            && lead >= *limit
        {
            notes.push(format!(
                "idle.warning_lead {lead} is not below {name}, {limit}: the warning comes at its half"
            ));
        }
    }
    for name in idle.into_iter().filter(|t| catalogue.is_enabled(t)) {
        let signals = catalogue.signals(name, None);
        let busy = signals.contains(&Signal::KernelBusy) || signals.contains(&Signal::ProductBusy);
        if !busy && !(tells && signals.contains(&Signal::CgroupCpu)) {
            notes.push(format!(
                "session type {name}: warned only and never stopped for idleness, because nothing tells whether it works"
            ));
        }
        if name == "code-server" {
            notes.push(
                "session type code-server: an open editor counts as activity, so its idle time starts when the page is closed"
                    .to_owned(),
            );
        }
    }
    let of = |limit: Option<_>| limit.map_or_else(|| "off".to_owned(), |l: Span| l.to_string());
    let policy = format!(
        "idle policy: idle {}, lifetime {}, warning {lead} before",
        of(all.idle_timeout),
        of(all.max_lifetime)
    );
    if notes.is_empty() {
        return Probe::ok(ID, Area::SessionTypes, policy);
    }
    let mut probe = Probe::warning(ID, Area::SessionTypes, policy);
    probe.lines.extend(notes);
    probe
}

/// CHK-STYP-06. No operation of the helper looks into an image, and an image
/// that nobody looked into is never said to be good.
fn images(config: &Config) -> Option<Probe> {
    const ID: &str = "CHK-STYP-06";
    let mut backends = config.backends.iter();
    let backend = backends.find(|b| b.kind == BackendKind::Container)?;
    let of_images = config.presets.iter().filter(|p| serves(backend, p));
    let mut lines = of_images.map(|p| {
        format!(
            "preset images: {} of the preset {} is not looked into; a start shows whether it has {}",
            p.base,
            p.name,
            p.session_types.join(", ")
        )
    });
    let Some(first) = lines.next() else {
        return Some(Probe::ok(
            ID,
            Area::SessionTypes,
            "preset images: no preset names one",
        ));
    };
    let mut probe = Probe::not_run(
        ID,
        Area::SessionTypes,
        first,
        "start a session of each type from each image, and rebuild an image that lacks a product",
    );
    probe.lines.extend(lines);
    Some(probe)
}

async fn installed(config: &Config, around: &Surroundings) -> Probe {
    const ID: &str = "CHK-STYP-02";
    const FIX: &str =
        "install the product in the named range, or take its type out of session_types.enabled";
    let (mut good, mut wrong, mut notes) = (Vec::new(), Vec::new(), Vec::new());
    let (mut disabled, mut unanswered) = (Vec::new(), Vec::new());
    for (name, definition) in around.catalogue.definitions() {
        // CHK-STYP-01 tells what is wrong with a definition.
        let Ok(definition) = definition else { continue };
        let is_enabled = config.session_types.iter().any(|t| t == name);
        // CHK-STYP-06 is about the images.
        let of_images = is_enabled && !around.catalogue.is_of_host(name);
        let found = if of_images {
            Installed::Ready(Vec::new())
        } else {
            around.catalogue.installed_patiently(definition).await
        };
        if !is_enabled {
            if matches!(found, Installed::Ready(_)) {
                disabled.push(name.to_owned());
            }
            continue;
        }
        match found.verdict(definition) {
            Ok(()) if of_images => good.push(format!("{name} (from images alone)")),
            Ok(()) => good.push(name.to_owned()),
            Err(why) if found == Installed::Unanswered => unanswered.push(why),
            Err(why) => wrong.push(format!(
                "session type {name}: {why} ({})",
                ErrorCode::SessionTypeUnavailable
            )),
        }
        for backend in &config.backends {
            if let Some(why) = definition.partial_listener(shares_loopback(backend.kind)) {
                notes.push(format!(
                    "session type {name}: private_listener is partial on the backend {}: {why}",
                    backend.name
                ));
            }
        }
        let start = config.lifecycle.start_timeout;
        if definition.readiness.timeout >= start {
            notes.push(format!(
                "session type {name}: its readiness timeout {} is not below lifecycle.start_timeout {start}",
                definition.readiness.timeout
            ));
        }
    }
    let with_lines = |mut probe: Probe, lines: Vec<String>| {
        probe.lines = lines;
        probe
    };
    if !wrong.is_empty() {
        return with_lines(Probe::problem(ID, Area::SessionTypes, "", FIX), wrong);
    }
    if !unanswered.is_empty() {
        let fix =
            "run the command again; if it stays so, run the version command of the product by hand";
        return with_lines(Probe::not_run(ID, Area::SessionTypes, "", fix), unanswered);
    }
    if config.session_types.is_empty() {
        notes.push(
            "session types: session_types.enabled is empty, so nobody can start a session"
                .to_owned(),
        );
    }
    if !notes.is_empty() {
        return with_lines(Probe::warning(ID, Area::SessionTypes, ""), notes);
    }
    let mut line = format!("session types: {} enabled and present", good.join(", "));
    if !disabled.is_empty() {
        line = format!("{line}; installed and disabled: {}", disabled.join(", "));
    }
    Probe::ok(ID, Area::SessionTypes, line)
}

/// Names the keys that this kind of store does not use, so that nobody waits
/// for their effect.
fn unused_keys(config: &Config, mut probe: Probe) -> Probe {
    let unused = &config.store.unused;
    if !unused.is_empty() {
        probe.lines.push(format!(
            "store: {} unused with store.kind = \"{}\"",
            unused.join(" and "),
            config.store.kind()
        ));
    }
    probe
}

async fn schema(config: &Config, around: &Surroundings) -> Probe {
    const ID: &str = "CHK-OPS-01";
    let kind = config.store.kind();
    let facts = match &around.store {
        Ok(None) => {
            return Probe::ok(
                ID,
                Area::Operations,
                format!("store: {kind}, will be created at first start"),
            );
        }
        Ok(Some(store)) => store.facts().await,
        Err(error) => Err(error.clone()),
    };
    let facts = match facts {
        Ok(facts) => facts,
        Err(error) => {
            return Probe::not_run(
                ID,
                Area::Operations,
                format!("store: {kind}, {}", with_code(&error)),
                "see CHK-CFG-07",
            );
        }
    };
    let now = around.clock.now();
    let lease = match &facts.lease {
        Some(lease) if lease.expires_at > now => "held by a running server",
        _ => "none",
    };
    let (found, own) = (facts.schema_version, facts.binary_schema_version);
    let line = format!("store: {kind}, schema {found}, lease {lease}");
    if found == own {
        Probe::ok(
            ID,
            Area::Operations,
            format!("{line}, no pending migrations"),
        )
    } else if found < own {
        Probe::warning(
            ID,
            Area::Operations,
            format!("{line}; the next start brings the schema to {own}"),
        )
    } else if number(env!("CARGO_PKG_VERSION")) >= number(&facts.min_binary_version) {
        Probe::warning(
            ID,
            Area::Operations,
            format!("{line}, which is newer than the schema {own} of this program"),
        )
    } else {
        Probe::refused(
            ID,
            Area::Operations,
            &Error::new(
                ErrorCode::StoreSchemaNewer,
                format!(
                    "{line}; it needs a program of at least {}, and this one is {}",
                    facts.min_binary_version,
                    env!("CARGO_PKG_VERSION")
                ),
            ),
            "start a program of that version, or restore a backup that this one supports",
        )
    }
}

/// `1.2.3` as numbers, by which versions are compared.
pub(super) fn number(version: &str) -> (u64, u64, u64) {
    let mut parts = version
        .split(['.', '-', '+', '~'])
        .map(|p| p.parse().unwrap_or(0));
    let mut next = || parts.next().unwrap_or(0);
    (next(), next(), next())
}

/// Holds the tables of this program against each other. The document is an
/// argument, so that a test can give a wrong one.
pub(super) fn surfaces(document: &serde_json::Value) -> Probe {
    const ID: &str = "CHK-OPS-06";
    let mut wrong = Vec::new();
    let mut known = BTreeSet::new();
    for operation in ops::current() {
        for (index, (method, path)) in operation.routes.iter().enumerate() {
            let method = method.as_str().to_lowercase();
            let id = &document["paths"][path][&method]["operationId"];
            let own = match index {
                0 => operation.id.to_owned(),
                _ => format!("{}.remove", operation.id),
            };
            if *id != own {
                wrong.push(format!("the description lacks the operation {own}"));
            }
            known.insert((*path, method));
        }
    }
    for (path, methods) in document["paths"].as_object().into_iter().flatten() {
        for method in methods.as_object().into_iter().flatten().map(|m| m.0) {
            if !known.contains(&(path.as_str(), method.clone())) {
                wrong.push(format!("no operation has the route {method} {path}"));
            }
        }
    }
    for code in ErrorCode::ALL {
        let entry = code.entry();
        if entry.likely_cause.is_empty() || entry.operator_action.is_empty() {
            wrong.push(format!("the error {code} has no entry"));
        }
    }
    if wrong.is_empty() {
        return Probe::ok(
            ID,
            Area::Operations,
            "surfaces: operation rows, OpenAPI description and error entries agree",
        );
    }
    Probe::problem(
        ID,
        Area::Operations,
        format!(
            "surfaces: {} ({})",
            wrong.join(", "),
            ErrorCode::InternalUnexpected
        ),
        "install the package openseat-studio again; if that does not help, report the row that is named",
    )
}

fn retention(config: &Config) -> Probe {
    const ID: &str = "CHK-OPS-02";
    let keep = &config.retention;
    let mut notes = Vec::new();
    if keep.audit.std() == SHORTEST_AUDIT {
        notes.push(format!(
            "retention.audit is {}, the shortest time that is allowed",
            keep.audit
        ));
    }
    if keep.audit_hold {
        notes.push("retention.audit_hold is true: nothing is purged while it stands".to_owned());
    }
    if notes.is_empty() {
        return Probe::ok(
            ID,
            Area::Operations,
            format!(
                "retention: audit {}, sign-in tombstones {}, token tombstones {}, deleted-user names {}; next purge deletes nothing younger than its retention",
                keep.audit,
                keep.sign_in_session_tombstone,
                keep.token_tombstone,
                keep.deleted_user_name
            ),
        );
    }
    let mut probe = Probe::warning(ID, Area::Operations, "");
    probe.lines = notes;
    probe
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lock_is_found_by_its_inode() {
        let locks = "1: POSIX  ADVISORY  WRITE 100 fd:01:77 0 EOF\n\
                     2: FLOCK  ADVISORY  WRITE 200 fd:01:88 0 EOF\n";
        assert!(holds_lock(locks, 88));
        // A lock of another kind is not the one of the server.
        assert!(!holds_lock(locks, 77));
        assert!(!holds_lock(locks, 8));
        assert!(!holds_lock("", 88));
    }

    /// CFG-09: a lock that stands is found, however many come and go.
    #[test]
    fn a_lock_is_found_on_a_busy_host() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = std::env::temp_dir().join(format!("studio-locks-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let address = "127.0.0.1:8490";
        std::fs::write(dir.join("serve.lock"), address).unwrap();
        let held = std::fs::File::open(dir.join("serve.lock")).unwrap();
        held.try_lock().unwrap();
        let done = AtomicBool::new(false);
        let missed = std::thread::scope(|scope| {
            for busy in 0..2 {
                let (dir, done) = (&dir, &done);
                scope.spawn(move || {
                    while !done.load(Ordering::Relaxed) {
                        let lock = |n| {
                            let file = dir.join(format!("{busy}-{n}"));
                            let file = std::fs::File::create(file).unwrap();
                            // A child of another test can hold it still.
                            let _ = file.try_lock();
                            file
                        };
                        let locks: Vec<_> = (0..60).map(lock).collect();
                        drop(locks);
                    }
                });
            }
            let missed = (0..300).filter(|_| held_address(&dir).is_none()).count();
            done.store(true, Ordering::Relaxed);
            missed
        });
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(missed, 0);
    }

    /// CFG-09: what listens on a low port is read, because it may not be tried.
    #[test]
    fn a_listener_of_the_kernel_table_covers_its_addresses() {
        let line = |address: &str, state: &str| {
            listening(&format!(
                "   0: {address} 00000000:0000 {state} 00000000:00000000 00:00000000 0 0 1 1"
            ))
        };
        let local = u32::from_ne_bytes([127, 0, 0, 1]);
        let local = line(&format!("{local:08X}:01BB"), "0A").unwrap();
        assert_eq!(local, "127.0.0.1:443".parse().unwrap());
        assert!(line("00000000:01BB", "01").is_none(), "no listener");
        let v4 = line("00000000:01BB", "0A").unwrap();
        let v6 = line("00000000000000000000000000000000:01BB", "0A").unwrap();
        let at = |text: &str| text.parse::<SocketAddr>().unwrap();
        for (a, b, expected) in [
            (local, "127.0.0.1:443", true),
            (local, "0.0.0.0:443", true),
            (local, "192.0.2.1:443", false),
            (local, "127.0.0.1:444", false),
            (v4, "192.0.2.1:443", true),
            (v4, "[::1]:443", false),
            (v6, "192.0.2.1:443", true),
            (v6, "[2001:db8::1]:443", true),
        ] {
            assert_eq!(covers(a, at(b)), expected, "{a} {b}");
        }
    }
}
