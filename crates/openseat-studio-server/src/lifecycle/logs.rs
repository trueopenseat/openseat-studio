//! Reading a log of a session (BKND-03). Who may read which source is
//! decided before this.

use super::Lifecycle;
use openseat_studio_proxy::Channels;
use openseat_studio_store::model::SessionObject;
use openseat_studio_types::agent::{LogRing, StreamOpen, StreamTarget};
use openseat_studio_types::api::{LogLineView, LogSource, LogView};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::launcher::ObjectRef;
use openseat_studio_types::session::{ObjectRowStatus, Session, SessionState};
use openseat_studio_types::time::Timestamp;
use std::time::Duration;
use tokio::io::AsyncReadExt;

const GONE: &str = "The process or container of this session does not exist any more. Only the start-up log is kept.";
const NO_AGENT: &str =
    "The agent of this session is not connected, so the output of the product cannot be read now.";
const PRUNED: &str = "The start-up log of this generation was pruned; only the five most recent generations are kept.";
/// How many generations keep their start-up log.
const KEPT_GENERATIONS: u32 = 5;
/// How long an agent may take for its log.
const READ_LIMIT: Duration = Duration::from_secs(10);

/// Which lines of which log.
#[derive(Clone, Copy, Debug)]
pub struct LogQuery {
    /// The log.
    pub source: LogSource,
    /// The generation, and the current one without it.
    pub generation: Option<u32>,
    /// The most lines, counted from the end.
    pub tail: u32,
    /// Only lines at or after this time.
    pub since: Option<Timestamp>,
}

impl Lifecycle {
    /// Lines of one log of a session.
    pub async fn logs(&self, session: &Session, query: LogQuery) -> Result<LogView> {
        let generation = query.generation.unwrap_or(session.generation);
        if generation == 0 || generation > session.generation {
            return Err(Error::new(
                ErrorCode::RequestInvalid,
                "The session has no such generation.",
            )
            .with("generation", generation));
        }
        let row = self.parts.store.object(session.id, generation).await?;
        let object = row.as_ref().and_then(|row| existing(session, row));
        let current = generation == session.generation;
        let connected = current && self.signals(session).agent_connected;

        let mut note = object.is_none().then_some(GONE);
        let (mut lines, mut truncated) = (Vec::new(), false);
        match (query.source, &object) {
            (LogSource::Startup, _) => {
                let log = self.parts.store.startup_log(session.id, generation).await?;
                if let Some(log) = log {
                    lines = serde_json::from_value(log.tail).map_err(|error| {
                        tracing::error!(%error, "a stored start-up log cannot be read");
                        Error::of(ErrorCode::StoreUnavailable)
                    })?;
                    truncated = log.truncated;
                } else if generation + KEPT_GENERATIONS <= session.generation {
                    // Its object is gone too, or stands apart from this answer.
                    return Ok(LogView {
                        source: query.source,
                        generation,
                        lines,
                        truncated: true,
                        object_present: false,
                        note: Some(PRUNED.to_owned()),
                    });
                }
            }
            (_, None) => {}
            (source, Some(object)) => {
                let ring = if source == LogSource::Agent {
                    LogRing::Agent
                } else {
                    LogRing::Runtime
                };
                let read = if connected {
                    self.ring(session, ring, query.tail).await
                } else {
                    Err(Error::of(ErrorCode::AgentNotConnected))
                };
                match read {
                    Ok(read) => (lines, truncated) = read,
                    Err(e) if e.code == ErrorCode::AgentNotConnected => match ring {
                        LogRing::Agent => {
                            let most = query.tail.saturating_add(1);
                            (lines, truncated) = self
                                .backend_lines(object.clone(), most, query.since)
                                .await?;
                        }
                        LogRing::Runtime => note = Some(NO_AGENT),
                    },
                    Err(e) => return Err(e),
                }
            }
        }
        if let Some(since) = query.since {
            lines.retain(|line| line.at >= since);
        }
        let over = lines.len().saturating_sub(query.tail as usize);
        lines.drain(..over);
        Ok(LogView {
            source: query.source,
            generation,
            lines,
            truncated: truncated || over > 0,
            object_present: object.is_some(),
            note: note.map(str::to_owned),
        })
    }

    /// The end of a ring of the agent, and whether older lines exist or may
    /// exist.
    async fn ring(
        &self,
        session: &Session,
        source: LogRing,
        tail: u32,
    ) -> Result<(Vec<LogLineView>, bool)> {
        const LONGEST_LINE: u64 = 16 * 1024;
        // Enough for the lines that are asked for, unless they are very long.
        let tail_bytes = (u64::from(tail) * 512)
            .max(256 * 1024)
            .min(self.parts.config.agent.log_ring_bytes.get());
        let open = StreamOpen {
            target: StreamTarget::Log {
                source,
                tail_bytes,
                follow: false,
            },
            request_id: RequestId::new(),
        };
        let mut stream = self.parts.agents.open(session.id, open).await?;
        let mut bytes = Vec::new();
        // The lines travel as JSON, which is longer than their text. An agent
        // belongs to the person of the session, so what it sends is bounded.
        let limit = tail_bytes.saturating_mul(8).saturating_add(1 << 20);
        let read = async { (&mut stream).take(limit).read_to_end(&mut bytes).await };
        match tokio::time::timeout(READ_LIMIT, read).await {
            Ok(Ok(_)) => {}
            _ => return Err(Error::of(ErrorCode::AgentNotConnected)),
        }
        let lines: Vec<LogLineView> = bytes
            .split(|b| *b == b'\n')
            .filter_map(|line| serde_json::from_slice(line).ok())
            .collect();
        let text: u64 = lines.iter().map(|l| l.text.len() as u64 + 1).sum();
        Ok((lines, text + LONGEST_LINE > tail_bytes))
    }
}

/// The object of a row, where it may still exist.
fn existing(session: &Session, row: &SessionObject) -> Option<ObjectRef> {
    let current = row.generation == session.generation;
    if row.status == ObjectRowStatus::Removed || (current && session.state == SessionState::Lost) {
        return None;
    }
    Some(ObjectRef {
        backend: row.backend.clone(),
        name: row.object_name.clone(),
        nonce: row.nonce.clone()?,
    })
}
