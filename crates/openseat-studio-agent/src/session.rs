//! The agent itself (AGNT-05, AGNT-06): it dials the server, starts the
//! product from the plan, watches it and serves the streams.
//!
//! It runs on one thread. The parts share an [`Agent`]: the product writes
//! its state into it, and the connection of the moment tells the server.

use crate::bootstrap::Places;
use crate::dial::Endpoint;
use crate::holders::Holders;
use crate::hooks::Hooks;
use crate::http::Injection;
use crate::logs::Ring;
use crate::pod::probe;
use crate::processes::{Children, end_all, signal_of};
use crate::ssh::{HostKey, MAX_FILES};
use crate::streams::Traffic;
use crate::{link, product};
use openseat_studio_types::agent::{BootstrapFile, ExitReason};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::launcher::Plan;
use openseat_studio_types::time::{Clock, SystemClock, Timestamp};
use rustix::process::Signal;
use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::signal::unix::{Signal as Signals, SignalKind, signal};
use tokio::sync::{Semaphore, watch};

/// The time for the last frames when the agent ends.
const LAST_WORDS: Duration = Duration::from_secs(2);

/// What the agent was started with.
pub struct Start {
    /// Where its material lies.
    pub places: Places,
    /// The material.
    pub bootstrap: BootstrapFile,
    /// The ring that the lines of the agent go to.
    pub lines: Ring,
    /// The signals that ask it to end.
    pub stops: Stops,
}

/// The signals that ask the agent to end.
pub struct Stops {
    terminate: Signals,
    interrupt: Signals,
}

impl Stops {
    /// Handles them from now on. One that comes before the session runs is
    /// kept until then. It needs the runtime of the agent.
    pub fn new() -> Result<Self> {
        let of = |kind| signal(kind).map_err(|e| system("wait for signals", &e));
        Ok(Self {
            terminate: of(SignalKind::terminate())?,
            interrupt: of(SignalKind::interrupt())?,
        })
    }

    /// Waits for either of them.
    pub async fn asked(&mut self) {
        tokio::select! {
            _ = self.terminate.recv() => tracing::info!("The backend asks the agent to end."),
            _ = self.interrupt.recv() => tracing::info!("The agent was interrupted."),
        }
    }
}

/// Where the product stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    /// No plan came yet, or the product was not ready yet.
    Starting,
    Ready {
        since: Timestamp,
    },
    NotReady {
        since: Timestamp,
        detail: String,
    },
    Ended {
        code: Option<i32>,
        signal: Option<String>,
        reason: Option<ExitReason>,
    },
}

/// A plan that the agent took on.
pub(crate) struct Accepted {
    pub plan: Plan,
    /// The secret of the bridge, once it was made.
    pub injection: OnceLock<Injection>,
}

/// What the parts of the agent share.
pub(crate) struct Agent {
    pub places: Places,
    pub bootstrap: BootstrapFile,
    /// The runtime directory without a link in its path.
    pub runtime_dir: PathBuf,
    pub uid: u32,
    pub started_at: Timestamp,
    /// The agent's own lines.
    pub lines: Ring,
    /// The output of the product.
    pub output: Ring,
    pub children: Children,
    /// The key of the SSH server.
    pub host_key: HostKey,
    pub accepted: OnceLock<Accepted>,
    /// The hooks of the operator.
    pub hooks: Hooks,
    pub phase: watch::Sender<Phase>,
    /// Whether the product was ready at any time.
    pub was_ready: watch::Sender<bool>,
    /// The process of the product, 0 without one.
    pub product: AtomicU32,
    pub traffic: Traffic,
    pub holders: Holders,
    /// Whether other sessions have the same loopback address. The server says
    /// it before it sends a plan.
    pub shared_loopback: AtomicBool,
    /// One permit for each file that SFTP may hold open in the session.
    pub files: Arc<Semaphore>,
    /// The terminals that are open, by the request of their stream.
    pub terminals: Mutex<HashMap<RequestId, OwnedFd>>,
    /// The number of the last report.
    pub seq: AtomicU64,
    /// Set when the session ends: no new connection is made.
    pub ending: watch::Sender<Option<(Signal, Duration)>>,
    /// Set when nothing more will happen: the connection is closed.
    pub finished: watch::Sender<bool>,
}

impl Agent {
    pub fn product(&self) -> Option<u32> {
        Some(self.product.load(Ordering::Relaxed)).filter(|p| *p != 0)
    }

    /// Begins the end of the session. The first order counts.
    pub fn end(&self, signal: Signal, grace: Duration) {
        self.ending.send_if_modified(|order| {
            let first = order.is_none();
            order.get_or_insert((signal, grace));
            first
        });
    }

    /// The end as the plan orders it, which is the end where no frame said
    /// how.
    fn end_as_planned(&self) {
        let (signal, grace) = self
            .accepted
            .get()
            .map_or((Signal::TERM, Duration::ZERO), |a| {
                let signal = signal_of(&a.plan.stop_signal).unwrap_or(Signal::TERM);
                (signal, a.plan.stop_grace.std())
            });
        self.end(signal, grace);
    }
}

fn system(what: &str, error: &std::io::Error) -> Error {
    Error::new(
        ErrorCode::InternalUnexpected,
        format!("The agent cannot {what}: {error}."),
    )
}

/// Runs until the session ends, and gives the exit status of the agent.
pub async fn run(start: Start) -> Result<u8> {
    let Start {
        places,
        bootstrap,
        lines,
        mut stops,
    } = start;
    let endpoint = Endpoint::of(&bootstrap)?;
    openseat_shim::sweep::become_reaper();
    let runtime_dir = places
        .runtime_dir
        .canonicalize()
        .map_err(|e| system("use its runtime directory", &e))?;
    let agent = Arc::new(Agent {
        places,
        bootstrap,
        runtime_dir,
        uid: rustix::process::geteuid().as_raw(),
        started_at: SystemClock.now(),
        lines,
        output: Ring::default(),
        children: Children::default(),
        host_key: HostKey::generate()?,
        accepted: OnceLock::new(),
        hooks: Hooks::default(),
        phase: watch::Sender::new(Phase::Starting),
        was_ready: watch::Sender::new(false),
        product: AtomicU32::new(0),
        traffic: Traffic::default(),
        holders: Holders::default(),
        shared_loopback: AtomicBool::new(true),
        files: Arc::new(Semaphore::new(MAX_FILES)),
        terminals: Mutex::default(),
        seq: AtomicU64::new(0),
        ending: watch::Sender::new(None),
        finished: watch::Sender::new(false),
    });
    let reaper = Arc::clone(&agent);
    tokio::spawn(async move {
        if let Err(error) = reaper.children.reap().await {
            tracing::error!(%error, "The agent cannot wait for its children.");
        }
    });

    probe::note(&agent.places, false);
    let mut link = tokio::spawn(link::run(Arc::clone(&agent), endpoint));
    let mut ending = agent.ending.subscribe();
    let mut status = 0;
    let mut link_ended = false;
    tokio::select! {
        _ = ending.wait_for(Option::is_some) => {}
        () = stops.asked() => {}
        _ = &mut link => {
            // The server refuses this agent for good.
            status = 1;
            link_ended = true;
        }
    }
    agent.end_as_planned();
    let order = *agent.ending.borrow();
    if let Some((signal, grace)) = order {
        end_all(signal, grace, agent.product()).await;
    }
    let mut ran = false;
    if agent.accepted.get().is_some() && agent.hooks.are_done() {
        // The task of the product has the exit status by now, or soon.
        let mut phase = agent.phase.subscribe();
        let ended = phase.wait_for(|p| matches!(p, Phase::Ended { .. }));
        ran = matches!(tokio::time::timeout(LAST_WORDS, ended).await, Ok(Ok(_)));
    }
    if !link_ended {
        // The connection does not come back once the session ends, and with
        // it go the hooks that were not sent.
        tokio::select! {
            () = agent.hooks.finish(ran) => {}
            _ = &mut link => link_ended = true,
            () = stops.asked() => {}
        }
        end_all(Signal::TERM, LAST_WORDS, None).await;
    }
    product::forget(&agent);
    agent.finished.send_replace(true);
    if !link_ended {
        let _ = tokio::time::timeout(LAST_WORDS, link).await;
    }
    Ok(status)
}
