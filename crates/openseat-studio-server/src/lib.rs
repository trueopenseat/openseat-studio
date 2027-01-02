//! The server: it joins the store, the sign-in, the backends, the agents and
//! the proxy, and speaks HTTP.
//!
//! Each module belongs to one work package of `docs/build-plan.md`.

#![warn(missing_docs)]

pub mod agents;
pub mod api;
pub mod backup;
pub mod catalogue;
pub mod check;
mod clusters;
pub mod health;
pub mod homes;
mod keys;
pub mod lifecycle;
pub mod listener;
pub mod network_evidence;
pub mod restore;
pub mod script;
pub mod serve;
pub mod telemetry;
pub mod upgrade;
pub mod usage;
pub mod web;

use openseat_studio_auth::{Auth, identity::Accounts};
use openseat_studio_launch::Backends;
use openseat_studio_proxy::Proxy;
use openseat_studio_proxy::ladder::Ladder;
use openseat_studio_store::Store;
use openseat_studio_types::config::Config;
use openseat_studio_types::time::Clock;
use std::sync::Arc;

/// Who sent a request, as far as the connection tells. It stands beside the
/// `RequestId` in the extensions of every request.
#[derive(Clone, Copy, Debug)]
pub struct Client {
    /// The address of the client, behind the trusted proxies.
    pub address: std::net::IpAddr,
    /// Whether the client used HTTPS.
    pub https: bool,
}

/// Everything that a request handler reaches. It is cheap to clone.
#[derive(Clone)]
pub struct App {
    /// The configuration.
    pub config: Arc<Config>,
    /// The store.
    pub store: Arc<dyn Store>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// Sign-in and tokens.
    pub auth: Auth,
    /// Host accounts.
    pub accounts: Accounts,
    /// The backends.
    pub backends: Backends,
    /// What can be started.
    pub catalogue: Arc<catalogue::Catalogue>,
    /// The connected agents.
    pub agents: Arc<agents::Agents>,
    /// The sessions.
    pub lifecycle: Arc<lifecycle::Lifecycle>,
    /// The session hosts.
    pub proxy: Arc<Proxy>,
    /// What goes to the collector of the operator, if there is one.
    pub telemetry: telemetry::Telemetry,
    /// What the sessions of this host use.
    pub usage: Arc<usage::Usage>,
    /// What the health listener says.
    pub health: Arc<health::Health>,
    /// The lock on the data directory, where this server took it at its
    /// start.
    pub(crate) lock: Option<Arc<std::fs::File>>,
    /// The creates with an idempotency key that run now.
    pub running: api::request::Running,
    /// Rung when somebody's rights may have ended, for the answers that go on.
    pub rights: tokio::sync::watch::Sender<()>,
    /// True from when the server was asked to stop.
    pub stopping: tokio::sync::watch::Sender<bool>,
    /// Rung when this instance is not the active one any more. Whoever began
    /// before that ends, however soon the lease is back.
    pub lost: tokio::sync::watch::Sender<()>,
}

impl App {
    /// Joins the parts.
    #[must_use]
    pub fn new(
        config: Arc<Config>,
        store: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
        accounts: Accounts,
        backends: Backends,
    ) -> Self {
        let ladder = Ladder::of(&config);
        let lifecycle = lifecycle::Lifecycle::new;
        Self::join(config, store, clock, accounts, backends, ladder, lifecycle)
    }

    /// The same, where a test answers for the list of public suffixes of the
    /// host.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_suffixes(
        config: Arc<Config>,
        store: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
        accounts: Accounts,
        backends: Backends,
        suffixes: &openseat_studio_proxy::ladder::SuffixList,
    ) -> Self {
        let ladder = Ladder::with(&config, Some(suffixes));
        let lifecycle = lifecycle::Lifecycle::new;
        Self::join(config, store, clock, accounts, backends, ladder, lifecycle)
    }

    fn join(
        config: Arc<Config>,
        store: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
        accounts: Accounts,
        backends: Backends,
        ladder: Ladder,
        lifecycle: impl FnOnce(lifecycle::Parts) -> lifecycle::Lifecycle,
    ) -> Self {
        let agents = Arc::new(agents::Agents::new(
            config.clone(),
            store.clone(),
            clock.clone(),
        ));
        let catalogue = Arc::new(catalogue::Catalogue::new(config.clone()));
        let lifecycle = Arc::new(lifecycle(lifecycle::Parts {
            config: config.clone(),
            store: store.clone(),
            clock: clock.clone(),
            accounts: accounts.clone(),
            backends: backends.clone(),
            catalogue: catalogue.clone(),
            agents: agents.clone(),
        }));
        let proxy = Arc::new(Proxy::new(openseat_studio_proxy::Parts {
            config: config.clone(),
            store: store.clone(),
            clock: clock.clone(),
            channels: agents.clone(),
            activity: lifecycle.clone(),
            ladder,
        }));
        // The proxy holds the lifecycle, so this way back must not hold it.
        let told = Arc::downgrade(&proxy);
        lifecycle.on_left_running(move |id| {
            if let Some(proxy) = told.upgrade() {
                proxy.access_changed(openseat_studio_proxy::Changed::Session(id));
            }
        });
        let auth = Auth::new(config.clone(), store.clone(), clock.clone());
        let usage = Arc::new(usage::Usage::new(clock.clone()));
        Self {
            config,
            store,
            clock,
            auth,
            accounts,
            backends,
            catalogue,
            agents,
            lifecycle,
            proxy,
            telemetry: telemetry::Telemetry::default(),
            usage,
            health: Arc::default(),
            lock: None,
            running: api::request::Running::default(),
            rights: tokio::sync::watch::Sender::new(()),
            stopping: tokio::sync::watch::Sender::new(false),
            lost: tokio::sync::watch::Sender::new(()),
        }
    }

    /// Has the open connections and the answers that go on judged at once.
    /// Call it after the change is committed.
    pub fn access_changed(&self, changed: openseat_studio_proxy::Changed) {
        self.proxy.access_changed(changed);
        self.rights.send_replace(());
    }
}
