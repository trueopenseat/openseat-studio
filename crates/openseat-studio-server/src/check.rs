//! `openseat-studio check`: what stands in the way of a working Studio
//! (CFG-08, BKND-02, HOST-04, OPEN-05).
//!
//! It may run beside a server and beside another `check`: it writes nothing,
//! takes no lock and makes no file. The one exception is the canary of a
//! backend, which needs `--probe-external`.

mod backends;
mod content;
mod extend;
mod host;
mod kubernetes;
mod offline;
mod pam;
pub(crate) mod report;
mod runtime;
mod settings;
mod shares;
mod ssh;

pub use host::WrongPeer;
pub use report::Report;

use crate::catalogue::Catalogue;
use crate::lifecycle::{DryRun, dry_run};
use crate::network_evidence;
use openseat_studio_auth::identity::{ChildLookup, Lookup};
use openseat_studio_launch::Backends;
use openseat_studio_launch::systemd::HelperClient;
use openseat_studio_proxy::ladder::SuffixList;
use openseat_studio_store::{AnyStore, Store};
use openseat_studio_types::config::{Config, check_secret_file};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::helper::Ping;
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::names::{HELPER_SOCKET, PRODUCT};
use openseat_studio_types::time::{Clock, SystemClock};
use report::{Area, Probe, with_code};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// What to check.
#[derive(Clone, Debug)]
pub struct Options {
    /// The configuration file.
    pub config: PathBuf,
    /// Whether the external probes run too, the canary among them.
    pub probe_external: bool,
    /// How the helper treated root, where root has tried.
    pub wrong_peer: Option<WrongPeer>,
}

/// What the probes look at beside the configuration. A test gives its own.
struct Surroundings {
    helper: HelperClient,
    helper_socket: PathBuf,
    /// Who owns the directory of the socket: root.
    helper_owner: u32,
    wrong_peer: Option<WrongPeer>,
    /// The account that the server has, where this host has it.
    server: Option<PosixIdentity>,
    backends: Backends,
    catalogue: Catalogue,
    /// The Public Suffix List, or what is wrong with its file.
    suffixes: std::result::Result<SuffixList, String>,
    lookup: Arc<dyn Lookup>,
    resolve: content::Resolve,
    clock: Arc<dyn Clock>,
    /// The store. `None` before the first start of a server.
    store: Result<Option<Arc<dyn Store>>>,
    uid: u32,
    runtime: runtime::Runtime,
    pam: pam::Pam,
}

/// Runs the probes in their order. It changes nothing but the evidence of a
/// canary.
pub async fn run(options: Options) -> Report {
    let config = match Config::load(&options.config) {
        Ok(config) => Arc::new(config),
        Err(errors) => return unusable(&options, &errors),
    };
    let lookup = Arc::new(ChildLookup {
        // A lookup without the program fails, and its probe says so.
        program: std::env::current_exe().unwrap_or_default(),
        timeout: config.identity.lookup_timeout.std(),
    });
    let opened = open_store(&config).await;
    // Without a store there is no installation yet, and so no object of it.
    let installation = match &opened {
        Ok(Some(store)) => store.shared().installation_id().await.ok(),
        _ => None,
    };
    let kept = opened.as_ref().ok().and_then(Option::as_ref);
    let kept = kept.map(AnyStore::shared);
    let around = Surroundings {
        helper: HelperClient::new(HELPER_SOCKET.into()),
        helper_socket: HELPER_SOCKET.into(),
        helper_owner: 0,
        wrong_peer: options.wrong_peer,
        server: server_account(),
        backends: Backends::from_config(
            &config,
            installation.unwrap_or_else(InstallationId::new),
            HELPER_SOCKET.into(),
            network_evidence::of(kept),
        ),
        catalogue: Catalogue::new(config.clone()),
        suffixes: SuffixList::load(&config.content.public_suffix_list),
        lookup,
        resolve: content::addresses,
        clock: Arc::new(SystemClock),
        store: match &opened {
            Ok(Some(store)) => Ok(Some(store.shared())),
            Ok(None) => Ok(None),
            Err(error) => Err(error.clone()),
        },
        uid: rustix::process::geteuid().as_raw(),
        runtime: runtime::Runtime::of_this_host(),
        pam: pam::Pam::of_this_host(&config),
    };
    let report = examine(&config, &around, options.probe_external).await;
    if let Ok(Some(store)) = opened {
        store.close().await;
    }
    report
}

/// `openseat-studio reconcile --dry-run`: what the next pass would do. It
/// changes nothing and may run beside the server.
pub async fn reconcile(file: &Path, only: Option<&str>) -> Result<DryRun, Vec<Error>> {
    let config = Config::load(file)?;
    if let Some(name) = only
        && !config.backends.iter().any(|b| b.name == name)
    {
        let what = "The configuration has no backend of this name.";
        return Err(vec![Error::new(ErrorCode::ConfigBadValue, what)]);
    }
    let Some(store) = open_store(&config).await.map_err(|e| vec![e])? else {
        let what = "There is no store yet: start the server first.";
        return Err(vec![Error::new(ErrorCode::StoreUnavailable, what)]);
    };
    let run = async {
        let installation = store.shared().installation_id().await?;
        let evidence = network_evidence::of(Some(store.shared()));
        let backends = Backends::from_config(&config, installation, HELPER_SOCKET.into(), evidence);
        dry_run(&config, &*store.shared(), &SystemClock, &backends, only).await
    };
    let run = run.await.map_err(|e| vec![e]);
    store.close().await;
    run
}

/// The account that the package has made for the server. A package makes it in
/// the files of the host, so no name service is asked, which could hang.
#[must_use]
pub fn server_account() -> Option<PosixIdentity> {
    let read = |file: &str| std::fs::read_to_string(file).ok();
    account_in(&read("/etc/passwd")?, &read("/etc/group")?)
}

fn account_in(passwd: &str, group: &str) -> Option<PosixIdentity> {
    let fields = |line: &str| line.split(':').map(str::to_owned).collect::<Vec<_>>();
    let account = passwd
        .lines()
        .map(fields)
        .find(|f| f.len() == 7 && f[0] == PRODUCT)?;
    let groups = group.lines().map(fields).filter(|f| f.len() == 4);
    Some(PosixIdentity {
        uid: account[2].parse().ok()?,
        gid: account[3].parse().ok()?,
        groups: groups
            .filter(|f| f[3].split(',').any(|m| m == PRODUCT))
            .filter_map(|f| f[2].parse().ok())
            .collect(),
        name: PRODUCT.to_owned(),
        home: account[5].clone().into(),
        shell: account[6].clone().into(),
    })
}

/// Asks the helper as root, which it has to refuse. `None` where it gave no
/// answer.
pub async fn wrong_peer() -> Option<WrongPeer> {
    let end = Instant::now() + Duration::from_secs(2);
    let helper = HelperClient::new(HELPER_SOCKET.into());
    match helper
        .call(Ping {}, end, ErrorCode::LauncherUnavailable)
        .await
    {
        Ok(_) => Some(WrongPeer::Answered),
        Err(e) if e.code == ErrorCode::AccessDenied => Some(WrongPeer::Refused),
        Err(_) => None,
    }
}

async fn open_store(config: &Config) -> Result<Option<AnyStore>> {
    // Who can read the address is told by a probe of its own, and nothing is
    // sent from a file that others may have written.
    if let Some(file) = &config.store.url_file {
        check_secret_file("store.url_file", file, rustix::process::geteuid().as_raw())?;
    }
    AnyStore::open_for_check(&config.store).await
}

/// A file that cannot be used is the only thing that the report is about.
fn unusable(options: &Options, errors: &[Error]) -> Report {
    let file = options.config.display();
    let lines: Vec<String> = errors.iter().map(with_code).collect();
    let mut probe = Probe::problem(
        "CHK-CFG-01",
        Area::Configuration,
        "",
        format!("correct {file} and run the command again"),
    );
    probe.lines = lines;
    let mut probes = vec![probe];
    probes.extend(settings::sign_in_problems(errors));
    probes.extend(shares::problems(errors));
    probes.extend(extend::problems(errors));
    Report {
        probes,
        external_not_run: Vec::new(),
        backends: Vec::new(),
    }
}

async fn examine(config: &Arc<Config>, around: &Surroundings, external: bool) -> Report {
    let mut probes = vec![Probe::ok(
        "CHK-CFG-01",
        Area::Configuration,
        "configuration: valid",
    )];
    // The setting without any isolation is told before everything else.
    probes.push(content::unsafe_settings(config));
    settings::probes(config, around, external, &mut probes).await;
    host::probes(config, around, &mut probes).await;
    let backends = backends::probes(config, around, external, &mut probes).await;
    kubernetes::probes(config, around, external, &mut probes).await;
    content::probes(config, around, external, &mut probes).await;
    shares::probes(config, around, &mut probes).await;
    ssh::probes(config, &around.catalogue, &mut probes);
    extend::probes(config, around, &mut probes).await;
    probes.push(offline::probe(config, &around.catalogue.inventory()));
    let mut external_not_run = Vec::new();
    if !external {
        external_not_run.extend(["CHK-LIFE-03", "CHK-LIFE-04"]);
        if config.telemetry.otlp_endpoint.is_some() {
            external_not_run.push("CHK-CFG-08");
        }
        if config.auth.oidc.is_some() {
            external_not_run.push("CHK-SIGN-02");
        }
        if config.auth.ldap.is_some() {
            external_not_run.push("CHK-SIGN-07");
        }
        if config.content.domain.is_some() {
            external_not_run.push("CHK-ORIG-02");
        }
        if config.extensions.gallery_url.is_some() {
            external_not_run.push("CHK-STYP-04");
        }
        if config.backends.iter().any(|b| b.kubernetes.is_some()) {
            external_not_run.extend(kubernetes::OF_THE_CLUSTER);
        }
    }
    Report {
        probes,
        external_not_run,
        backends,
    }
}

#[cfg(test)]
mod tests;
