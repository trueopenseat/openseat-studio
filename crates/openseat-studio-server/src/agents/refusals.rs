//! The cap of the audit events of refused agents (AGNT-02): ten in a minute
//! for each local account, and one event at the end of the minute that counts
//! the rest.

use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::id::{RequestId, SessionId};
use openseat_studio_types::time::Timestamp;
use std::collections::HashMap;
use std::time::Duration;

const MINUTE: Duration = Duration::from_secs(60);
const MOST_EVENTS: u32 = 10;
const MOST_SESSIONS: usize = 100;

/// The refusals of the running minute, by the uid of the peer.
#[derive(Default)]
pub(super) struct Refusals(HashMap<u32, Minute>);

struct Minute {
    began: Timestamp,
    written: u32,
    suppressed: u64,
    sessions: Vec<SessionId>,
}

fn event() -> NewAuditEvent {
    NewAuditEvent::new(AuditKind::AgentRefused, Actor::ANONYMOUS, Outcome::Denied)
}

impl Refusals {
    /// Counts a refusal and gives the events to write now.
    pub(super) fn note(
        &mut self,
        uid: u32,
        session: SessionId,
        code: ErrorCode,
        request: RequestId,
        now: Timestamp,
    ) -> Vec<NewAuditEvent> {
        let mut events = self.ended(now);
        let minute = self.0.entry(uid).or_insert(Minute {
            began: now,
            written: 0,
            suppressed: 0,
            sessions: Vec::new(),
        });
        if minute.written < MOST_EVENTS {
            minute.written += 1;
            let word = code.as_str().trim_start_matches("agent.");
            events.push(
                event()
                    .about(session)
                    .because(code)
                    .from_request(request, None)
                    .with("refusal", word),
            );
        } else {
            minute.suppressed += 1;
            if minute.sessions.len() < MOST_SESSIONS && !minute.sessions.contains(&session) {
                minute.sessions.push(session);
            }
        }
        events
    }

    /// Forgets the minutes that have passed and gives their events. A clock
    /// that was set back ends a minute too.
    pub(super) fn ended(&mut self, now: Timestamp) -> Vec<NewAuditEvent> {
        self.take(|m| now < m.began || now.since(m.began) >= MINUTE)
    }

    /// The events of every minute, at the end of the server.
    pub(super) fn all(&mut self) -> Vec<NewAuditEvent> {
        self.take(|_| true)
    }

    fn take(&mut self, over: impl Fn(&Minute) -> bool) -> Vec<NewAuditEvent> {
        self.0
            .extract_if(|_, minute| over(minute))
            .filter(|(_, minute)| minute.suppressed > 0)
            .map(|(_, minute)| {
                let sessions: Vec<String> =
                    minute.sessions.iter().map(ToString::to_string).collect();
                event()
                    .with("suppressed", minute.suppressed)
                    .with("suppressed_sessions", sessions)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AGNT-02: a local user who fills their own minute hides nobody else's
    /// refusals, and the sessions of the hidden ones are kept.
    #[test]
    fn a_source_writes_ten_events_a_minute_and_one_that_counts() {
        let mut refusals = Refusals::default();
        let start = Timestamp::from_millis(1_000_000);
        let (a, b) = (SessionId::new(), SessionId::new());
        let mut note = |uid, session, now| {
            refusals.note(
                uid,
                session,
                ErrorCode::AgentWrongSession,
                RequestId::new(),
                now,
            )
        };
        for _ in 0..10 {
            let events = note(1000, a, start);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].subject, Some(a.to_string()));
            assert_eq!(events[0].reason.as_deref(), Some("agent.wrong_session"));
            assert_eq!(events[0].detail["refusal"], "wrong_session");
        }
        for session in [b, a, b] {
            assert!(note(1000, session, start).is_empty());
        }
        assert_eq!(note(1001, b, start).len(), 1);
        assert!(
            refusals
                .ended(start.plus(Duration::from_millis(59_999)))
                .is_empty()
        );
        let events = refusals.ended(start.plus(MINUTE));
        assert_eq!(events.len(), 1, "only the source that was capped");
        assert_eq!(events[0].subject, None);
        assert_eq!(events[0].detail["suppressed"], 3);
        assert_eq!(
            events[0].detail["suppressed_sessions"],
            serde_json::json!([b.to_string(), a.to_string()])
        );
        assert!(refusals.all().is_empty());
    }
}
