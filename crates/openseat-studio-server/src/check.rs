//! `openseat-studio check`: what stands in the way of a working Studio
//! (CFG-08, BKND-02, HOST-04, OPEN-05).
//!
//! It may run beside a server and beside another `check`: it writes nothing,
//! takes no lock and makes no file. The one exception is the canary of a
//! backend, which needs `--probe-external`.

mod backends;
mod content;
mod host;
mod report;
mod settings;

pub use host::WrongPeer;
pub use report::Report;

use crate::catalogue::Catalogue;
use openseat_studio_auth::identity::{ChildLookup, Lookup};
use openseat_studio_launch::Backends;
use openseat_studio_launch::systemd::HelperClient;
use openseat_studio_proxy::ladder::SuffixList;
use openseat_studio_store::repo::Installation;
use openseat_studio_store::{SqliteStore, Store};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::identity::{LookupAnswer, PosixIdentity};
use openseat_studio_types::names::{HELPER_SOCKET, PRODUCT};
use openseat_studio_types::time::{Clock, SystemClock};
use report::{Area, Probe, with_code};
use std::path::PathBuf;
use std::sync::Arc;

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
    suffixes: Option<SuffixList>,
    lookup: Arc<dyn Lookup>,
    clock: Arc<dyn Clock>,
    /// The store. `None` before the first start of a server.
    store: Result<Option<Arc<dyn Store>>>,
    uid: u32,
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
    let server = match lookup.lookup(PRODUCT.to_owned()).await {
        Ok(LookupAnswer::Found(account)) => Some(account),
        _ => None,
    };
    let opened = open_store(&config).await;
    // Without a store there is no installation yet, and so no object of it.
    let installation = match &opened {
        Ok(Some(store)) => store.installation_id().await.ok(),
        _ => None,
    };
    let around = Surroundings {
        helper: HelperClient::new(HELPER_SOCKET.into()),
        helper_socket: HELPER_SOCKET.into(),
        helper_owner: 0,
        wrong_peer: options.wrong_peer,
        server,
        backends: Backends::from_config(
            &config,
            installation.unwrap_or_else(InstallationId::new),
            HELPER_SOCKET.into(),
        ),
        catalogue: Catalogue::new(config.clone()),
        suffixes: SuffixList::of_this_host(),
        lookup,
        clock: Arc::new(SystemClock),
        store: match &opened {
            Ok(Some(store)) => Ok(Some(Arc::new(store.clone()))),
            Ok(None) => Ok(None),
            Err(error) => Err(error.clone()),
        },
        uid: rustix::process::geteuid().as_raw(),
    };
    let report = examine(&config, &around, options.probe_external).await;
    if let Ok(Some(store)) = opened {
        store.close().await;
    }
    report
}

async fn open_store(config: &Config) -> Result<Option<SqliteStore>> {
    if config.store.path.exists() {
        SqliteStore::open_for_check(&config.store.path)
            .await
            .map(Some)
    } else {
        Ok(None)
    }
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
    Report {
        probes: vec![probe],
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
    settings::probes(config, around, &mut probes).await;
    host::probes(config, around, &mut probes).await;
    let backends = backends::probes(config, around, external, &mut probes).await;
    content::probes(config, around, external, &mut probes).await;
    let mut external_not_run = Vec::new();
    if !external {
        external_not_run.extend(["CHK-LIFE-03", "CHK-LIFE-04"]);
        if config.content.domain.is_some() {
            external_not_run.push("CHK-ORIG-02");
        }
        if config.extensions.gallery_url.is_some() {
            external_not_run.push("CHK-STYP-04");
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
