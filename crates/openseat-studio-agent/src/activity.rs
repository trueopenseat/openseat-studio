//! What the agent reports without being asked: raw signals of activity and
//! the listeners of the session. It never says that a session is idle.

use crate::link::Out;
use crate::processes::{cpu_of_cgroup, cpu_of_tree};
use crate::product;
use crate::session::Agent;
use crate::sockets::{Tables, own_listeners};
use openseat_studio_types::agent::{ActivityReport, AgentFrame, PortsReport, Welcome};
use std::path::Path;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::spawn_blocking;
use tokio::time::{Instant, sleep};

/// How often the agent looks for a change of the listeners.
const LOOK: Duration = Duration::from_secs(1);

struct Usage {
    tree: u64,
    group: Option<u64>,
    connections: Option<u32>,
}

/// Reads `/proc`, which can take a while on a large host.
async fn usage(agent: &Agent) -> Usage {
    let (product, uid) = (agent.product(), agent.uid);
    spawn_blocking(move || Usage {
        tree: product.map_or(0, cpu_of_tree),
        group: cpu_of_cgroup(),
        connections: Tables::read().ok().map(|t| t.connected(uid)),
    })
    .await
    .unwrap_or(Usage {
        tree: 0,
        group: None,
        connections: None,
    })
}

/// Reports the signals at every interval.
pub(crate) async fn report(agent: &Agent, welcome: &Welcome, send: &UnboundedSender<Out>) {
    let mut before = usage(agent).await;
    loop {
        sleep(welcome.activity_interval.std()).await;
        let product_busy = match agent.accepted.get() {
            Some(accepted) => product::busy(accepted).await,
            None => None,
        };
        let now = usage(agent).await;
        let frame = AgentFrame::Activity(ActivityReport {
            seq: 0,
            last_stream_activity_at: agent.traffic.last(),
            open_streams: agent.traffic.open(),
            terminal_input_at: agent.traffic.terminal_input(),
            child_cpu_ms_delta: now.tree.saturating_sub(before.tree),
            established_connections: now.connections.unwrap_or(0),
            cgroup_cpu_ms_delta: now
                .group
                .zip(before.group)
                .map(|(now, before)| now.saturating_sub(before)),
            product_busy,
        });
        before = now;
        if send.send(Out::Report(frame)).is_err() {
            return;
        }
    }
}

/// Reports the listeners when they change and at every interval.
pub(crate) async fn ports(agent: &Agent, welcome: &Welcome, send: &UnboundedSender<Out>) {
    let every = welcome.ports_interval.std();
    let mut told: Option<(Vec<_>, Instant)> = None;
    loop {
        let (dir, uid) = (agent.runtime_dir.clone(), agent.uid);
        let found = spawn_blocking(move || own_listeners(Path::new(&dir), uid)).await;
        // A table that cannot be read is no empty list: nothing is told.
        if let Ok(Ok(listeners)) = found {
            let due = told
                .as_ref()
                .is_none_or(|(old, at)| *old != listeners || at.elapsed() >= every);
            if due {
                let report = PortsReport {
                    seq: 0,
                    listeners: listeners.clone(),
                };
                if send.send(Out::Report(AgentFrame::Ports(report))).is_err() {
                    return;
                }
                told = Some((listeners, Instant::now()));
            }
        }
        sleep(LOOK.min(every)).await;
    }
}
