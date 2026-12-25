//! The session: its states, the reasons for them and the only table of
//! transitions (LIFE-01 to LIFE-04), and what is asked of a session (DOM-05).

use crate::Handle;
use crate::error::{Error, ErrorCode, LastError, Result};
use crate::id::{SessionEventId, SessionId, UserId};
use crate::identity::IdentitySource;
use crate::launcher::HomeSpec;
use crate::time::Timestamp;
use serde::{Deserialize, Serialize};

macro_rules! words {
    ($(#[$doc:meta])* $name:ident { $( $(#[$vdoc:meta])* $variant:ident => $text:literal, )* }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub enum $name { $( $(#[$vdoc])* #[serde(rename = $text)] $variant, )* }

        impl $name {
            /// Every value, in the order of its table.
            pub const ALL: &'static [Self] = &[ $( Self::$variant, )* ];

            /// The word as it is stored and shown.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $( Self::$variant => $text, )* }
            }

            /// Reads a stored word.
            #[must_use]
            pub fn from_word(word: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.as_str() == word)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}
pub(crate) use words;

words! {
    /// The state of a session.
    SessionState {
        /// Accepted, and no worker has begun.
        Pending => "pending",
        /// Being created, until the product is ready.
        Starting => "starting",
        /// The product is ready.
        Running => "running",
        /// Being stopped.
        Stopping => "stopping",
        /// No object is left. It can be resumed.
        Stopped => "stopped",
        /// It ended or could not start. Its object may still exist.
        Failed => "failed",
        /// Its object cannot be found.
        Lost => "lost",
        /// Being deleted.
        Deleting => "deleting",
        /// A tombstone.
        Deleted => "deleted",
    }
}

impl SessionState {
    /// Whether the session counts towards the cap of its owner (SOPS-01).
    #[must_use]
    pub const fn counts_towards_cap(self) -> bool {
        !matches!(self, Self::Stopped | Self::Deleted)
    }

    /// Whether an operation is in progress in this state.
    #[must_use]
    pub const fn in_progress(self) -> bool {
        matches!(
            self,
            Self::Pending | Self::Starting | Self::Stopping | Self::Deleting
        )
    }

    /// The refusal of a request that the table does not allow here.
    #[must_use]
    pub fn refusal(self) -> Error {
        Error::of(if self.in_progress() {
            ErrorCode::SessionOperationInProgress
        } else {
            ErrorCode::SessionInvalidTransition
        })
    }
}

macro_rules! reasons {
    ($( $variant:ident => $text:literal, $sentence:literal; )*) => {
        words! {
            /// Why a session is in its state.
            Reason { $( #[doc = $sentence] $variant => $text, )* }
        }

        impl Reason {
            /// The sentence that a person reads.
            #[must_use]
            pub const fn sentence(self) -> &'static str {
                match self { $( Self::$variant => $sentence, )* }
            }
        }
    };
}

reasons! {
    Queued => "queued", "Your session is accepted and waiting to start.";
    CreatingSession => "creating_session", "The Studio is creating your session.";
    PreparingHome => "preparing_home", "Your home directory is being prepared.";
    WaitingForAgent => "waiting_for_agent", "Waiting for your session to connect to the Studio.";
    StartingProduct => "starting_product", "Your session is up; waiting for the editor or notebook to be ready.";
    Ready => "ready", "Your session is ready.";
    StopRequestedByUser => "stop_requested_by_user", "You stopped this session.";
    StopRequestedByAdministrator => "stop_requested_by_administrator", "An administrator stopped this session.";
    StopRequestedByPolicy => "stop_requested_by_policy", "A policy of your organisation stopped this session.";
    Stopped => "stopped", "The session is stopped. The files in your home are kept and you can resume it.";
    DeleteRequested => "delete_requested", "The session is being deleted. Your home is kept.";
    Deleted => "deleted", "The session was deleted. Your home is kept.";
    PendingTimeout => "pending_timeout", "The session could not be started in time. Try again, or ask your administrator.";
    StartTimeout => "start_timeout", "The session did not become ready in time. The start-up log says why.";
    AgentNeverConnected => "agent_never_connected", "The session started but never connected to the Studio. The start-up log says why.";
    LaunchRefusedProtection => "launch_refused_protection", "This backend cannot provide a protection the session needs. Ask your administrator.";
    EnvironmentRefused => "environment_refused", "The environment of the repository could not be prepared. The build log says why.";
    OwnerNotPermitted => "owner_not_permitted", "The owner of this session is disabled or deleted, so it was not started.";
    LauncherError => "launcher_error", "The backend reported an error. The start-up log says more.";
    ObjectExited => "object_exited", "The session's process or container ended unexpectedly.";
    ProductExited => "product_exited", "The editor or notebook ended unexpectedly.";
    StartHookFailed => "start_hook_failed", "A start hook failed, so the session was not started. The start-up log says why.";
    StopTimeout => "stop_timeout", "The session could not be stopped in time and may still be running.";
    AgentUnreachable => "agent_unreachable", "The Studio lost contact with your session, which may still be running. Stop it or resume it.";
    AgentReconnected => "agent_reconnected", "Contact with your session is back.";
    ObjectMissing => "object_missing", "The Studio cannot find your session's process or container any more. Resume it to start a new one.";
    ObjectFound => "object_found", "Your session was found again and is running.";
}

words! {
    /// Who caused a change of state.
    LifecycleActor {
        /// The owner.
        User => "user",
        /// An administrator who is not the owner.
        Administrator => "administrator",
        /// A rule of the operator.
        Policy => "policy",
        /// The Studio.
        System => "system",
        /// The agent of the session.
        Agent => "agent",
        /// The launcher of the backend.
        Launcher => "launcher",
    }
}

words! {
    /// A row of the transition table.
    #[allow(missing_docs)]
    Transition {
        T1 => "T1", T2 => "T2", T3 => "T3", T4 => "T4", T5 => "T5", T6 => "T6",
        T7 => "T7", T8 => "T8", T9 => "T9", T10 => "T10", T11 => "T11", T12 => "T12",
        T13 => "T13", T14 => "T14", T15 => "T15", T16 => "T16", T17 => "T17", T18 => "T18",
    }
}

/// What one transition allows.
#[derive(Clone, Copy, Debug)]
pub struct Rule {
    /// The states that it leaves. Empty for the transition that makes the
    /// session.
    pub from: &'static [SessionState],
    /// The state that it enters.
    pub to: SessionState,
    /// Who may cause it.
    pub actors: &'static [LifecycleActor],
    /// The reasons that the new state may have.
    pub reasons: &'static [Reason],
}

impl Transition {
    /// The row of the table.
    #[must_use]
    pub const fn rule(self) -> Rule {
        use LifecycleActor as A;
        use Reason as R;
        use SessionState as S;
        const STOP: &[R] = &[
            R::StopRequestedByUser,
            R::StopRequestedByAdministrator,
            R::StopRequestedByPolicy,
        ];
        const PEOPLE: &[A] = &[A::User, A::Administrator, A::Policy];
        let (from, to, actors, reasons): (&[S], S, &[A], &[R]) = match self {
            Self::T1 => (&[], S::Pending, &[A::User], &[R::Queued]),
            Self::T2 => (
                &[S::Pending],
                S::Starting,
                &[A::System],
                &[R::CreatingSession],
            ),
            Self::T3 => (
                &[S::Pending],
                S::Failed,
                &[A::System],
                &[
                    R::LauncherError,
                    R::LaunchRefusedProtection,
                    R::EnvironmentRefused,
                    R::OwnerNotPermitted,
                    R::PendingTimeout,
                ],
            ),
            Self::T4 => (&[S::Starting], S::Running, &[A::Agent], &[R::Ready]),
            Self::T5 => (
                &[S::Starting],
                S::Failed,
                &[A::System, A::Agent],
                &[
                    R::StartTimeout,
                    R::AgentNeverConnected,
                    R::ObjectExited,
                    R::ProductExited,
                    R::StartHookFailed,
                ],
            ),
            Self::T6 => (&[S::Running, S::Failed], S::Stopping, PEOPLE, STOP),
            Self::T7 => (&[S::Starting], S::Stopping, PEOPLE, STOP),
            Self::T8 => (&[S::Stopping], S::Stopped, &[A::System], &[R::Stopped]),
            Self::T9 => (
                &[S::Stopping],
                S::Failed,
                &[A::System],
                &[R::StopTimeout, R::LauncherError],
            ),
            Self::T10 => (
                &[S::Running],
                S::Failed,
                &[A::Agent, A::Launcher],
                &[R::ProductExited, R::ObjectExited],
            ),
            Self::T11 => (
                &[S::Running],
                S::Failed,
                &[A::System],
                &[R::AgentUnreachable],
            ),
            Self::T12 => (
                &[S::Failed],
                S::Running,
                &[A::Agent],
                &[R::AgentReconnected],
            ),
            Self::T13 => (&[S::Running], S::Lost, &[A::System], &[R::ObjectMissing]),
            Self::T14 => (
                &[S::Lost],
                S::Running,
                &[A::System, A::Agent],
                &[R::ObjectFound],
            ),
            Self::T15 => (
                &[S::Stopped, S::Failed, S::Lost],
                S::Starting,
                &[A::User],
                &[R::CreatingSession],
            ),
            Self::T16 => (
                &[
                    S::Pending,
                    S::Starting,
                    S::Running,
                    S::Stopped,
                    S::Failed,
                    S::Lost,
                ],
                S::Deleting,
                &[A::User, A::Administrator],
                &[R::DeleteRequested],
            ),
            Self::T17 => (
                &[S::Deleting],
                S::Deleted,
                &[A::System, A::Administrator],
                &[R::Deleted],
            ),
            Self::T18 => (
                &[S::Stopping],
                S::Deleting,
                &[A::User, A::Administrator],
                &[R::DeleteRequested],
            ),
        };
        Rule {
            from,
            to,
            actors,
            reasons,
        }
    }

    /// Checks one change of state against the table. `now` is the state and
    /// reason of the session, and `None` for a session that does not exist
    /// yet. Returns the new state.
    pub fn apply(
        self,
        now: Option<(SessionState, Reason)>,
        actor: LifecycleActor,
        reason: Reason,
    ) -> Result<SessionState> {
        let rule = self.rule();
        match now {
            None if rule.from.is_empty() => {}
            None => return Err(Error::of(ErrorCode::SessionInvalidTransition)),
            Some((state, why)) => {
                // T12 leaves `failed` only where the agent was out of reach.
                if !rule.from.contains(&state)
                    || (self == Self::T12 && why != Reason::AgentUnreachable)
                {
                    return Err(state.refusal());
                }
            }
        }
        if !rule.actors.contains(&actor) || !rule.reasons.contains(&reason) {
            return Err(Error::new(
                ErrorCode::SessionInvalidTransition,
                format!("{self} has no actor {actor} with the reason {reason}."),
            ));
        }
        Ok(rule.to)
    }

    /// The transition of a stop request in this state.
    pub fn for_stop(state: SessionState) -> Result<Self> {
        match state {
            SessionState::Running | SessionState::Failed => Ok(Self::T6),
            SessionState::Starting => Ok(Self::T7),
            other => Err(other.refusal()),
        }
    }

    /// The transition of a resume request in this state.
    pub fn for_resume(state: SessionState) -> Result<Self> {
        if Self::T15.rule().from.contains(&state) {
            Ok(Self::T15)
        } else {
            Err(state.refusal())
        }
    }

    /// The transition of a delete request in this state.
    pub fn for_delete(state: SessionState) -> Result<Self> {
        match state {
            SessionState::Stopping => Ok(Self::T18),
            SessionState::Deleting | SessionState::Deleted => Err(state.refusal()),
            _ => Ok(Self::T16),
        }
    }
}

/// The reasons that follow one another while a session is `starting`. They
/// change the reason and not the state.
pub const STARTING_STEPS: [Reason; 4] = [
    Reason::CreatingSession,
    Reason::PreparingHome,
    Reason::WaitingForAgent,
    Reason::StartingProduct,
];

/// Whether a `starting` session may move from one sub-step to the other.
#[must_use]
pub fn is_starting_step(from: Reason, to: Reason) -> bool {
    let at = |r| STARTING_STEPS.iter().position(|s| *s == r);
    matches!((at(from), at(to)), (Some(a), Some(b)) if a < b)
}

words! {
    /// The operation that a worker has to finish.
    Intent {
        /// Nothing is in progress.
        None => "none",
        /// A start or a resume.
        Start => "start",
        /// A stop.
        Stop => "stop",
        /// A delete.
        Delete => "delete",
    }
}

words! {
    /// The status of the object row of one generation.
    ObjectRowStatus {
        /// The row was written before the launcher was called.
        Creating => "creating",
        /// The launcher returned the reference.
        Present => "present",
        /// A newer generation exists while this object may still.
        Stale => "stale",
        /// The intent to remove it is written.
        Removing => "removing",
        /// The launcher reported it gone.
        Removed => "removed",
    }
}

/// The stored reason of a state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateReason {
    /// The reason code.
    pub code: Reason,
    /// A text for the person, with no internal path, address or command.
    pub detail: String,
}

/// Who caused a request or a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventActor {
    /// The kind.
    pub kind: LifecycleActor,
    /// The user, for a user and an administrator only.
    pub id: Option<UserId>,
}

/// What a session starts from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Environment {
    /// A preset of the operator.
    Preset {
        /// Its name.
        name: String,
    },
}

/// What was asked of a session. It never changes after the start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSpec {
    /// The owner.
    pub owner: UserId,
    /// The name of the session type.
    pub session_type: String,
    /// What it starts from.
    pub environment: Environment,
    /// The name of the resource profile.
    pub resource_profile: String,
    /// The name of the backend.
    pub backend: String,
    /// Where the identity comes from.
    pub identity_source: IdentitySource,
    /// The home.
    pub home: HomeSpec,
}

/// The stored record of a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// The id.
    pub id: SessionId,
    /// The label of its host name.
    pub handle: Handle,
    /// What was asked.
    pub spec: SessionSpec,
    /// The state.
    pub state: SessionState,
    /// Why.
    pub reason: StateReason,
    /// The incarnation, from 1.
    pub generation: u32,
    /// The operation in progress.
    pub intent: Intent,
    /// When it was asked for.
    pub intent_at: Option<Timestamp>,
    /// Who asked.
    pub intent_actor: Option<EventActor>,
    /// How many attempts failed.
    pub intent_attempts: u32,
    /// The last failure.
    pub intent_last_error: Option<LastError>,
    /// When the row was written.
    pub created_at: Timestamp,
    /// When the state last changed.
    pub state_changed_at: Timestamp,
    /// The compare-and-set counter.
    pub row_version: i64,
}

/// One row of the history of a session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEvent {
    /// The id.
    pub id: SessionEventId,
    /// The session.
    pub session_id: SessionId,
    /// When.
    pub at: Timestamp,
    /// The state before, and null for the first row.
    pub from_state: Option<SessionState>,
    /// The state after.
    pub to_state: SessionState,
    /// Why.
    pub reason: Reason,
    /// Who.
    pub actor: EventActor,
    /// The generation at that time.
    pub generation: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_complete() {
        assert_eq!(SessionState::ALL.len(), 9);
        assert_eq!(Transition::ALL.len(), 18);
        assert_eq!(Reason::ALL.len(), 27);
        for reason in Reason::ALL {
            let step = STARTING_STEPS.contains(reason);
            let used = Transition::ALL
                .iter()
                .any(|t| t.rule().reasons.contains(reason));
            assert!(step || used, "{reason} has no transition");
            assert!(reason.sentence().ends_with('.'));
        }
    }

    /// AT-SESS-05: every pair of states outside the table is refused.
    #[test]
    fn only_the_table_moves_a_session() {
        for t in Transition::ALL {
            let rule = t.rule();
            for state in SessionState::ALL {
                let why = if *t == Transition::T12 {
                    Reason::AgentUnreachable
                } else {
                    Reason::Ready
                };
                let answer = t.apply(Some((*state, why)), rule.actors[0], rule.reasons[0]);
                if rule.from.contains(state) {
                    assert_eq!(answer.unwrap(), rule.to, "{t} from {state}");
                } else {
                    let code = answer.unwrap_err().code;
                    let expected = if state.in_progress() {
                        ErrorCode::SessionOperationInProgress
                    } else {
                        ErrorCode::SessionInvalidTransition
                    };
                    assert_eq!(code, expected, "{t} from {state}");
                }
            }
        }
        assert_eq!(
            Transition::T1
                .apply(None, LifecycleActor::User, Reason::Queued)
                .unwrap(),
            SessionState::Pending
        );
    }

    #[test]
    fn a_failed_session_returns_only_after_a_lost_contact() {
        let apply = |why| {
            Transition::T12.apply(
                Some((SessionState::Failed, why)),
                LifecycleActor::Agent,
                Reason::AgentReconnected,
            )
        };
        assert!(apply(Reason::AgentUnreachable).is_ok());
        assert!(apply(Reason::ProductExited).is_err());
    }

    #[test]
    fn an_actor_or_a_reason_outside_the_row_is_refused() {
        let now = Some((SessionState::Running, Reason::Ready));
        assert!(
            Transition::T6
                .apply(now, LifecycleActor::Agent, Reason::StopRequestedByUser)
                .is_err()
        );
        assert!(
            Transition::T6
                .apply(now, LifecycleActor::User, Reason::Stopped)
                .is_err()
        );
    }

    #[test]
    fn requests_find_their_transition() {
        use SessionState as S;
        assert_eq!(Transition::for_stop(S::Starting).unwrap(), Transition::T7);
        assert_eq!(
            Transition::for_stop(S::Pending).unwrap_err().code,
            ErrorCode::SessionOperationInProgress
        );
        assert_eq!(
            Transition::for_stop(S::Stopped).unwrap_err().code,
            ErrorCode::SessionInvalidTransition
        );
        assert_eq!(
            Transition::for_delete(S::Stopping).unwrap(),
            Transition::T18
        );
        assert_eq!(Transition::for_delete(S::Pending).unwrap(), Transition::T16);
        assert!(Transition::for_delete(S::Deleting).is_err());
        assert!(Transition::for_resume(S::Running).is_err());
        assert_eq!(Transition::for_resume(S::Lost).unwrap(), Transition::T15);
    }

    #[test]
    fn sub_steps_only_go_forward() {
        assert!(is_starting_step(
            Reason::CreatingSession,
            Reason::WaitingForAgent
        ));
        assert!(!is_starting_step(
            Reason::StartingProduct,
            Reason::PreparingHome
        ));
        assert!(!is_starting_step(Reason::Queued, Reason::PreparingHome));
    }

    #[test]
    fn stopped_and_deleted_sessions_do_not_count() {
        let counted: Vec<_> = SessionState::ALL
            .iter()
            .filter(|s| s.counts_towards_cap())
            .collect();
        assert_eq!(counted.len(), 7);
    }
}
