//! What the agent reports without being asked: raw signals of activity and
//! the listeners of the session. It never says that a session is idle.

use crate::link::Out;
use crate::processes::{cpu_of_cgroup, cpu_of_tree};
use crate::product;
use crate::session::Agent;
use crate::sockets::{Tables, described};
use openseat_studio_types::agent::{
    ActivityReport, AgentFrame, ListenerRole, PortListener, PortsReport, Welcome,
};
use openseat_studio_types::launcher::Listen;
use std::io;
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
            Some(accepted) => product::busy(agent, accepted).await,
            None => None,
        };
        let now = usage(agent).await;
        let frame = AgentFrame::Activity(ActivityReport {
            seq: 0,
            last_stream_activity_at: agent.traffic.last(),
            open_streams: agent.traffic.open(),
            terminal_input_at: agent.traffic.terminal_input(),
            ssh_input_at: agent.traffic.ssh_input(),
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

/// Says which listeners are none of the person's own programs. The server
/// does not know the plan, and offers no share of the others (SHAR-01).
fn name_role(listener: &mut PortListener, plan: Option<&Listen>, dir: &Path) {
    match listener {
        PortListener::Tcp {
            address,
            port,
            role,
        } => {
            // The product is given a port of the IPv4 loopback address.
            let ours = matches!(plan, Some(Listen::Port(own)) if own == port);
            let bound = address.to_canonical();
            if ours && (bound.is_ipv4() || bound.is_unspecified()) {
                *role = ListenerRole::Product;
            }
        }
        PortListener::Unix { path, role } => {
            if matches!(plan, Some(Listen::Socket(own)) if own == path) {
                *role = ListenerRole::Product;
            } else if path.parent() == Some(dir) {
                *role = ListenerRole::Studio;
            }
        }
    }
}

/// The listeners of the session. Where other sessions share its loopback
/// address, those of the same person are none of them.
async fn listeners(agent: &Agent, welcome: &Welcome) -> io::Result<Vec<PortListener>> {
    let (dir, uid) = (agent.runtime_dir.clone(), agent.uid);
    let mut tcp = spawn_blocking(Tables::read).await??.listeners;
    tcp.retain(|l| l.uid == uid);
    if welcome.shared_loopback {
        // A program that is new is looked up at once. The others need no look
        // through all processes of the host every second.
        let every = welcome.ports_interval.std();
        tcp = agent.holders.own(&tcp, uid, every, 1).await?;
    }
    spawn_blocking(move || described(tcp, &dir, uid)).await?
}

/// Reports the listeners when they change and at every interval.
pub(crate) async fn ports(agent: &Agent, welcome: &Welcome, send: &UnboundedSender<Out>) {
    let every = welcome.ports_interval.std();
    let mut told: Option<(Vec<_>, Instant)> = None;
    loop {
        // A table that cannot be read is no empty list: nothing is told.
        if let Ok(mut listeners) = listeners(agent, welcome).await {
            let plan = agent.accepted.get().map(|a| &a.plan.listen);
            for listener in &mut listeners {
                name_role(listener, plan, &agent.runtime_dir);
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn role(mut listener: PortListener, plan: &Listen) -> ListenerRole {
        name_role(&mut listener, Some(plan), Path::new("/run/s"));
        match listener {
            PortListener::Tcp { role, .. } | PortListener::Unix { role, .. } => role,
        }
    }

    /// AT-PORT-01-3: the agent says which listeners are not the person's.
    #[test]
    fn the_listeners_of_the_session_itself_are_named() {
        let tcp = |address: &str, port| PortListener::Tcp {
            address: address.parse().unwrap(),
            port,
            role: ListenerRole::default(),
        };
        let unix = |path: &str| PortListener::Unix {
            path: path.into(),
            role: ListenerRole::default(),
        };
        let port = Listen::Port(8080);
        assert_eq!(role(tcp("127.0.0.1", 8080), &port), ListenerRole::Product);
        assert_eq!(role(tcp("0.0.0.0", 8080), &port), ListenerRole::Product);
        assert_eq!(role(tcp("::", 8080), &port), ListenerRole::Product);
        assert_eq!(role(tcp("::1", 8080), &port), ListenerRole::Program);
        assert_eq!(role(tcp("127.0.0.1", 8081), &port), ListenerRole::Program);
        let socket = Listen::Socket("/run/s/product.sock".into());
        assert_eq!(
            role(unix("/run/s/product.sock"), &socket),
            ListenerRole::Product
        );
        assert_eq!(role(unix("/run/s/x.sock"), &socket), ListenerRole::Studio);
        assert_eq!(
            role(unix("/run/s/own/x.sock"), &socket),
            ListenerRole::Program
        );
        assert_eq!(role(tcp("127.0.0.1", 8080), &socket), ListenerRole::Program);
    }
}
