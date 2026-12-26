//! What an agent does for SSH: its host key, the connections that the server
//! opened to it, and what it tells of them (AGNT-03, SSH-02).

use super::connection::Connection;
use super::{Agents, Counted, admission, lock};
use crate::listener::network;
use openseat_studio_types::agent::{
    MAX_SSH_USER, SshEvent, SshHappened, SshRules, StreamOpen, StreamTarget, protocol_error,
};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{RequestId, SessionId, UserId};
use openseat_studio_types::ssh::{CHANNELS, HostKey};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// How many connections that have ended are still known. What an agent tells
/// of the end of one comes after its last byte.
const ENDED: usize = 256;

/// Who a connection was opened for.
#[derive(Clone, Debug)]
pub(crate) struct Line {
    /// The owner of the session.
    pub user: UserId,
    /// Where the connection came from.
    pub address: Option<String>,
}

struct Known {
    line: Line,
    /// Whether the event of the sign-in was written: once for a connection.
    signed_in: bool,
}

/// The SSH of one connection of an agent.
#[derive(Default)]
pub(super) struct Lines {
    host_key: Option<HostKey>,
    /// How many are open now.
    open: u32,
    known: HashMap<RequestId, Known>,
    ended: VecDeque<RequestId>,
}

/// The bytes of an SSH connection. It counts until it is dropped.
pub(crate) struct SshStream {
    stream: Counted,
    _place: Place,
}

struct Place {
    agents: Arc<Agents>,
    session: SessionId,
    request: RequestId,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut entries = lock(&self.agents.shared.entries);
        // The agent may have connected again, and knows nothing of it then.
        let Some(entry) = entries.get_mut(&self.session) else {
            return;
        };
        let lines = &mut entry.ssh;
        if !lines.known.contains_key(&self.request) {
            return;
        }
        lines.open = lines.open.saturating_sub(1);
        lines.ended.push_back(self.request);
        if lines.ended.len() > ENDED
            && let Some(oldest) = lines.ended.pop_front()
        {
            lines.known.remove(&oldest);
        }
    }
}

impl Agents {
    /// The host key that the agent of a generation sent on its connection.
    pub(crate) fn ssh_host_key(&self, session: SessionId, generation: u32) -> Option<HostKey> {
        let entries = lock(&self.shared.entries);
        let entry = entries
            .get(&session)
            .filter(|e| e.generation == generation && e.open.is_some())?;
        entry.ssh.host_key.clone()
    }

    /// Whether a generation has no place for one more connection.
    pub(crate) fn ssh_is_full(&self, session: SessionId) -> bool {
        let most = self.shared.config.ssh.max_connections_per_session;
        lock(&self.shared.entries)
            .get(&session)
            .is_some_and(|e| e.ssh.open >= most)
    }

    /// Opens a connection to the SSH server of a generation.
    pub(crate) async fn open_ssh(
        self: &Arc<Self>,
        session: SessionId,
        generation: u32,
        request: RequestId,
        line: Line,
    ) -> Result<SshStream> {
        {
            let mut entries = lock(&self.shared.entries);
            let entry = entries
                .get_mut(&session)
                .filter(|e| e.generation == generation && e.ssh.host_key.is_some())
                .ok_or_else(|| Error::of(ErrorCode::AgentNotConnected))?;
            if entry.ssh.open >= self.shared.config.ssh.max_connections_per_session {
                return Err(Error::of(ErrorCode::SshLimitReached));
            }
            let known = Known {
                line,
                signed_in: false,
            };
            entry.ssh.open += 1;
            entry.ssh.known.insert(request, known);
        }
        let place = Place {
            agents: Arc::clone(self),
            session,
            request,
        };
        let open = StreamOpen {
            target: StreamTarget::Ssh {},
            request_id: request,
        };
        Ok(SshStream {
            stream: self.open_stream(session, open).await?,
            _place: place,
        })
    }

    /// Writes the event of a refusal, within the cap of its source.
    pub(crate) async fn ssh_refused(&self, event: NewAuditEvent) {
        refused(&self.shared, event).await;
    }
}

async fn refused(shared: &super::Shared, event: NewAuditEvent) {
    let now = shared.clock.now();
    // Who has one address of IPv6 has a whole network of them.
    let source = event.source_addr.as_deref().and_then(|a| a.parse().ok());
    let source = source.map(network);
    let events = lock(&shared.ssh_refusals).note(source, event, now);
    admission::record(shared, events, now).await;
}

impl Connection<'_> {
    /// What the SSH server of the agent follows, where there is SSH.
    pub(super) async fn ssh_rules(&self) -> Result<Option<SshRules>> {
        let config = &self.shared.config;
        if !config.offers_ssh() {
            return Ok(None);
        }
        let (id, generation) = (self.session.id, self.session.generation);
        let object = self.shared.store.object(id, generation).await?;
        let identity = object.and_then(|o| o.identity);
        let ssh = &config.ssh;
        Ok(identity.map(|identity| SshRules {
            user: identity.name,
            agent_forwarding: ssh.agent_forwarding,
            allow_direct_tcpip: ssh.allow_direct_tcpip,
            max_channels: ssh.max_channels_per_connection,
            auth_timeout: ssh.auth_timeout,
            idle_timeout: ssh.idle_timeout,
        }))
    }

    pub(super) fn ssh_host_key(&self, line: &str) -> Result<()> {
        let key = HostKey::parse(line).ok_or_else(|| protocol_error("the host key is no key"))?;
        if let Some(entry) = lock(&self.shared.entries).get_mut(&self.session.id) {
            entry.ssh.host_key = Some(key);
        }
        Ok(())
    }

    /// Writes the event of what an agent tells. Code of the session could
    /// send it too, so it says something about this session only, and only
    /// about a connection that the server opened.
    pub(super) async fn ssh_event(&self, told: SshEvent) -> Result<()> {
        let fits = match (told.event, told.code) {
            (SshHappened::Refused, Some(ErrorCode::SshChannelRefused)) => told
                .channel
                .as_deref()
                .is_some_and(|c| CHANNELS.contains(&c)),
            (
                SshHappened::Refused,
                Some(ErrorCode::SshIdentityMismatch | ErrorCode::SshLimitReached),
            )
            | (SshHappened::Authenticated | SshHappened::Closed, None) => told.channel.is_none(),
            _ => false,
        };
        if !fits {
            return Err(protocol_error("an SSH event does not fit its kind"));
        }
        let (line, fingerprint) = {
            let mut entries = lock(&self.shared.entries);
            let lines = entries.get_mut(&self.session.id).map(|e| &mut e.ssh);
            let Some(lines) = lines else { return Ok(()) };
            let fingerprint = lines.host_key.as_ref().map(HostKey::fingerprint);
            let Some(known) = lines.known.get_mut(&told.request_id) else {
                tracing::debug!(session = %self.session.id, "an SSH event of no known connection");
                return Ok(());
            };
            if told.event == SshHappened::Authenticated
                && std::mem::replace(&mut known.signed_in, true)
            {
                return Ok(());
            }
            (known.line.clone(), fingerprint)
        };
        let event = |kind, outcome| {
            let mut event = NewAuditEvent::new(kind, Actor::user(line.user), outcome)
                .about(self.session.id)
                .from_request(told.request_id, line.address.clone())
                .with("generation", self.session.generation);
            if let Some(user) = &told.ssh_user {
                let user: String = user.chars().take(MAX_SSH_USER).collect();
                event = event.with("ssh_user", user);
            }
            event
        };
        match told.event {
            SshHappened::Authenticated => {
                let event = event(AuditKind::SshConnected, Outcome::Success)
                    .with("host_key_fingerprint", fingerprint);
                admission::record(self.shared, vec![event], self.now()).await;
            }
            SshHappened::Refused => {
                let mut event = event(AuditKind::SshRefused, Outcome::Denied);
                event.reason = told.code.map(|c| c.as_str().to_owned());
                if let Some(channel) = told.channel.as_deref() {
                    event = event.with("channel", channel);
                }
                refused(self.shared, event).await;
            }
            SshHappened::Closed => {}
        }
        Ok(())
    }
}

impl AsyncRead for SshStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
