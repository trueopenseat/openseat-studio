//! The protocol of the root helper (HLPR-01, HLPR-02), and its policy file.
//!
//! One connection carries one request and one reply, each a frame of
//! [`crate::frame`]. A request names an account and never a uid, a path, a
//! program, a unit property, a mount or a runtime argument.

use crate::Handle;
use crate::catalogue::{MIN_PROCESSES, ResourceProfile};
use crate::error::{Error, ErrorCode, ErrorObject, Result};
use crate::frame;
use crate::handle::ObjectName;
use crate::id::{InstallationId, RequestId, SessionId};
use crate::identity::Account;
use crate::launcher::{
    BackendKind, HomeSpec, Labels, Listing, LogStream, NetworkRule, ObjectRef, ObjectStatus,
    ProbeReason, Protection, StartMark,
};
use crate::names;
use crate::secret::{AgentSecretKind, Secret};
use crate::time::Timestamp;
use crate::units::{Cpu, Duration, Size};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// The protocol version of this build.
pub const VERSION: u32 = 1;
/// The longest grace that the helper honours.
pub const MAX_GRACE_SECS: u64 = 30;
/// The most log text in one answer, in bytes.
pub const MAX_LOG_ANSWER: usize = 512 * 1024;

/// The refusal of a request that is not valid. `what` names the class of
/// the field and never its value.
#[must_use]
pub fn bad_request(what: &str) -> Error {
    Error::new(
        ErrorCode::HelperBadRequest,
        "The launch helper refused a malformed request.",
    )
    .with("field", what)
}

/// The material of a session as a request carries it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct Bootstrap {
    pub launch_token: Secret,
    pub server_address: String,
    pub trust_anchor: String,
    pub handle: Handle,
}

/// The limits of a session, without the name of the profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct Resources {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<Cpu>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<Size>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes: Option<u32>,
}

impl From<&ResourceProfile> for Resources {
    fn from(p: &ResourceProfile) -> Self {
        Self {
            cpu: p.cpu,
            memory: p.memory,
            processes: p.processes,
        }
    }
}

macro_rules! operations {
    ($( $(#[$doc:meta])* $name:ident => $op:literal, $secs:literal, { $( $field:ident: $ty:ty, )* }; )*) => {
        $(
            $(#[$doc])*
            #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
            #[serde(deny_unknown_fields)]
            #[allow(missing_docs)]
            pub struct $name { $( pub $field: $ty, )* }
        )*

        /// An operation of the helper. The operations of containers and of
        /// repository jobs come with their stages.
        #[derive(Clone, Debug, PartialEq, Eq)]
        #[allow(missing_docs)]
        pub enum Operation { $( $name($name), )* }

        impl Operation {
            /// Every operation with its deadline in seconds.
            pub const ALL: &'static [(&'static str, u64)] = &[ $( ($op, $secs), )* ];

            /// The name of the operation.
            #[must_use]
            pub const fn name(&self) -> &'static str {
                match self { $( Self::$name(_) => $op, )* }
            }

            /// The time that the whole operation has.
            #[must_use]
            pub const fn deadline(&self) -> std::time::Duration {
                std::time::Duration::from_secs(match self { $( Self::$name(_) => $secs, )* })
            }

            fn members(&self) -> serde_json::Result<Value> {
                match self { $( Self::$name(fields) => serde_json::to_value(fields), )* }
            }

            fn read(op: &str, members: Value) -> Result<Self> {
                match op {
                    $( $op => Ok(Self::$name(read_members(members)?)), )*
                    _ => Err(bad_request("operation")),
                }
            }
        }
    };
}

operations! {
    /// Is the helper there?
    Ping => "ping", 2, {};
    /// Start the unit of a session.
    StartSession => "start_session", 45, {
        backend: String,
        session_id: SessionId,
        generation: u32,
        object_name: ObjectName,
        user_name: String,
        profile: Resources,
        labels: Labels,
        needs_shell: bool,
        network: NetworkRule,
        start_mark: StartMark,
        bootstrap: Bootstrap,
    };
    /// Stop one incarnation.
    StopSession => "stop_session", 40, {
        backend: String,
        generation: u32,
        object_name: ObjectName,
        nonce: String,
        grace: Duration,
    };
    /// Remove one incarnation.
    DeleteSession => "delete_session", 40, {
        backend: String,
        generation: u32,
        object_name: ObjectName,
        nonce: String,
    };
    /// Replace the bootstrap file of a session that exists.
    PlaceBootstrap => "place_bootstrap", 10, {
        backend: String,
        session_id: SessionId,
        generation: u32,
        object_name: ObjectName,
        bootstrap: Bootstrap,
    };
    /// List the objects of an installation.
    ListSessions => "list_sessions", 10, {
        backend: String,
        installation_id: InstallationId,
    };
    /// The status of one incarnation.
    SessionStatus => "session_status", 10, {
        backend: String,
        object_name: ObjectName,
        nonce: String,
    };
    /// The output of one incarnation.
    SessionLogs => "session_logs", 10, {
        backend: String,
        object_name: ObjectName,
        nonce: String,
        since: Option<Timestamp>,
        tail: Option<u32>,
        cursor: Option<String>,
    };
    /// Make a home ready.
    PrepareHome => "prepare_home", 30, {
        backend: String,
        user_name: String,
        home: HomeSpec,
    };
    /// Remove the home of a deleted user.
    RemoveHome => "remove_home", 25, {
        backend: String,
        user_name: String,
        authority: Authority,
    };
    /// Start one canary session, make attempts against it and remove it.
    Probe => "probe", 90, {
        backend: String,
        installation_id: InstallationId,
        canary_user_a: String,
        canary_user_b: String,
        attempts: Vec<Attempt>,
        profile: Resources,
        network: NetworkRule,
    };
    /// Read the facts of the host.
    CheckHost => "check_host", 10, {
        backend: String,
        canary_user_a: Option<String>,
        canary_user_b: Option<String>,
    };
}

/// The right to remove a home, as it crosses to the helper.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct Authority {
    pub uid: u32,
    pub name: String,
    pub request_id: RequestId,
    pub issued_at: Timestamp,
}

/// An attempt of the canary, named as the conformance cases are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Attempt {
    /// L06: a stop ends every process.
    StopEndsAll,
    /// L13: another account reads the bootstrap file.
    BootstrapPrivate,
    /// L14: the processes run as the account.
    DistinctIdentityAttempt,
    /// L15: one account reads the home of the other.
    FsIsolationAttempt,
    /// L16: one account signals and traces the other's processes.
    PeerIsolationAttempt,
    /// L17: one account connects to the other's listener.
    PrivateListenerAttempt,
    /// L18: a session goes over its memory limit.
    ResourceLimitsAttempt,
    /// L19: a session goes on without the server.
    SurvivesRestart,
    /// A session with no outbound network connects out.
    Egress,
}

impl Attempt {
    /// Every attempt, in the order of the cases.
    pub const ALL: [Self; 9] = [
        Self::StopEndsAll,
        Self::BootstrapPrivate,
        Self::DistinctIdentityAttempt,
        Self::FsIsolationAttempt,
        Self::PeerIsolationAttempt,
        Self::PrivateListenerAttempt,
        Self::ResourceLimitsAttempt,
        Self::SurvivesRestart,
        Self::Egress,
    ];

    /// The protection that a pass shows.
    #[must_use]
    pub const fn protection(self) -> Protection {
        match self {
            Self::StopEndsAll => Protection::ProcessCleanup,
            Self::BootstrapPrivate => Protection::CredentialPrivacy,
            Self::DistinctIdentityAttempt => Protection::DistinctIdentity,
            Self::FsIsolationAttempt => Protection::FsIsolation,
            Self::PeerIsolationAttempt => Protection::PeerIsolation,
            Self::PrivateListenerAttempt => Protection::PrivateListener,
            Self::ResourceLimitsAttempt => Protection::ResourceLimits,
            Self::SurvivesRestart => Protection::SurvivesStudioRestart,
            Self::Egress => Protection::NetworkPolicy,
        }
    }
}

fn read_members<T: DeserializeOwned>(members: Value) -> Result<T> {
    serde_json::from_value(members).map_err(|_| bad_request("members"))
}

/// One request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The id, which the reply repeats.
    pub id: RequestId,
    /// What to do.
    pub operation: Operation,
}

impl Request {
    /// The bytes of the frame.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut value = self
            .operation
            .members()
            .map_err(|_| bad_request("members"))?;
        if let Some(object) = value.as_object_mut() {
            object.insert("protocol_version".into(), VERSION.into());
            object.insert("request_id".into(), self.id.to_string().into());
            object.insert("op".into(), self.operation.name().into());
        }
        frame::encode(&value).map_err(|_| bad_request("frame"))
    }

    /// Reads the body of a request and checks every value in it. On an error
    /// the id is given back where one could be read, so that the refusal can
    /// name the request.
    pub fn decode(body: &[u8]) -> std::result::Result<Self, (Option<RequestId>, Error)> {
        let mut object: Map<String, Value> =
            frame::decode(body).map_err(|_| (None, bad_request("frame")))?;
        let id = object
            .remove("request_id")
            .as_ref()
            .and_then(Value::as_str)
            .and_then(|t| RequestId::parse(t).ok())
            .ok_or_else(|| (None, bad_request("request_id")))?;
        let read = move || {
            if object.remove("protocol_version") != Some(VERSION.into()) {
                return Err(bad_request("protocol_version"));
            }
            let op = object
                .remove("op")
                .ok_or_else(|| bad_request("operation"))?;
            let op = op.as_str().ok_or_else(|| bad_request("operation"))?;
            let operation = Operation::read(op, Value::Object(object))?;
            operation.check()?;
            Ok(operation)
        };
        match read() {
            Ok(operation) => Ok(Self { id, operation }),
            Err(error) => Err((Some(id), error)),
        }
    }
}

impl Operation {
    /// Checks the values that the type of a member does not.
    pub fn check(&self) -> Result<()> {
        match self {
            Self::Ping(_) => Ok(()),
            Self::StartSession(o) => {
                backend(&o.backend)?;
                object(&o.object_name, o.generation)?;
                user(&o.user_name)?;
                resources(&o.profile)?;
                if o.labels.session_id != o.session_id || o.labels.generation != o.generation {
                    return Err(bad_request("labels"));
                }
                if o.network == NetworkRule::AllowList {
                    return Err(bad_request("network"));
                }
                bootstrap(&o.bootstrap, &o.object_name)
            }
            Self::StopSession(o) => {
                backend(&o.backend)?;
                object(&o.object_name, o.generation)?;
                nonce(&o.nonce)?;
                if o.grace.millis() > MAX_GRACE_SECS * 1000 {
                    return Err(bad_request("grace"));
                }
                Ok(())
            }
            Self::DeleteSession(o) => {
                backend(&o.backend)?;
                object(&o.object_name, o.generation)?;
                nonce(&o.nonce)
            }
            Self::PlaceBootstrap(o) => {
                backend(&o.backend)?;
                object(&o.object_name, o.generation)?;
                bootstrap(&o.bootstrap, &o.object_name)
            }
            Self::ListSessions(o) => backend(&o.backend),
            Self::SessionStatus(o) => backend(&o.backend),
            Self::SessionLogs(o) => backend(&o.backend),
            Self::PrepareHome(o) => {
                backend(&o.backend)?;
                user(&o.user_name)
            }
            Self::RemoveHome(o) => {
                backend(&o.backend)?;
                user(&o.user_name)?;
                user(&o.authority.name)
            }
            Self::Probe(o) => {
                backend(&o.backend)?;
                user(&o.canary_user_a)?;
                user(&o.canary_user_b)?;
                if o.attempts.is_empty() || o.attempts.len() > Attempt::ALL.len() {
                    return Err(bad_request("attempts"));
                }
                resources(&o.profile)
            }
            Self::CheckHost(o) => {
                backend(&o.backend)?;
                o.canary_user_a
                    .iter()
                    .chain(&o.canary_user_b)
                    .try_for_each(|name| user(name))
            }
        }
    }
}

fn backend(name: &str) -> Result<()> {
    names::is_entry_name(name)
        .then_some(())
        .ok_or_else(|| bad_request("backend"))
}

fn object(name: &ObjectName, generation: u32) -> Result<()> {
    (generation > 0 && name.generation() == generation)
        .then_some(())
        .ok_or_else(|| bad_request("object_name"))
}

fn user(name: &str) -> Result<()> {
    (!name.is_empty() && !name.contains(['/', '\0', '\n']))
        .then_some(())
        .ok_or_else(|| bad_request("user_name"))
}

fn nonce(nonce: &str) -> Result<()> {
    (!nonce.is_empty())
        .then_some(())
        .ok_or_else(|| bad_request("nonce"))
}

fn resources(r: &Resources) -> Result<()> {
    let good =
        r.processes.is_none_or(|n| n >= MIN_PROCESSES) && r.memory.is_none_or(|m| m.get() > 0);
    good.then_some(()).ok_or_else(|| bad_request("profile"))
}

fn bootstrap(b: &Bootstrap, name: &ObjectName) -> Result<()> {
    let good = AgentSecretKind::of(b.launch_token.expose()) == Some(AgentSecretKind::Launch)
        && b.handle == name.handle()
        && b.server_address.starts_with('/')
        && b.trust_anchor.is_empty();
    good.then_some(()).ok_or_else(|| bad_request("bootstrap"))
}

/// The answer to [`Ping`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Pong {
    pub helper_version: String,
}

/// The answer to [`StartSession`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Started {
    pub object: ObjectRef,
    pub account: Account,
}

/// The answer to [`StopSession`] and [`DeleteSession`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Ended {
    pub code: Option<i32>,
    pub signal: Option<i32>,
}

/// The answer to [`PlaceBootstrap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Placement {
    Placed,
    Absent,
}

/// The answer to [`PlaceBootstrap`] as an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Placed {
    pub placement: Placement,
}

/// The answer to [`SessionStatus`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct StatusAnswer {
    pub status: ObjectStatus,
}

/// One line of the journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct LogLine {
    pub at: Timestamp,
    pub stream: LogStream,
    pub text: String,
}

/// The answer to [`SessionLogs`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Lines {
    pub lines: Vec<LogLine>,
    pub cursor: Option<String>,
}

/// The answer to [`PrepareHome`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct HomePrepared {
    pub path: PathBuf,
    pub created: bool,
    pub account: Account,
}

/// The answer to [`RemoveHome`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct HomeRemoved {
    pub removed: bool,
}

/// How an attempt of the canary ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum AttemptOutcome {
    Passed,
    Failed,
    NotMade,
}

/// How one attempt of [`Probe`] ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Attempted {
    pub attempt: Attempt,
    pub outcome: AttemptOutcome,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<ProbeReason>,
}

/// The answer to [`Probe`]: the attempts that were asked for, in that order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Attempts {
    pub attempts: Vec<Attempted>,
}

/// The names of the facts in [`HostFacts`] that the units of the host give.
/// A fact that could not be read is null.
pub mod fact {
    /// Text: the version of systemd, such as `255.4`.
    pub const SYSTEMD_VERSION: &str = "systemd_version";
    /// Number: 2 for the unified hierarchy of control groups, else 1.
    pub const CGROUP_VERSION: &str = "cgroup_version";
    /// List of text: the controllers that a session unit can have.
    pub const CONTROLLERS: &str = "controllers";
    /// Text: how sessions are started, `no_pam_session` in this version.
    pub const BRANCH: &str = "branch";
    /// List of text: the modules in the PAM session file, null without one.
    pub const PAM_SESSION_MODULES: &str = "pam_session_modules";
    /// Text: the version of the installed agent.
    pub const AGENT_VERSION: &str = "agent_version";
    /// Text: which file the agent is, null without one. It differs after
    /// each installation.
    pub const AGENT_FILE: &str = "agent_file";

    /// List of text: the properties of a session unit that this systemd
    /// does not have, null where that is not known.
    pub const TRANSIENT_PROPERTIES: &str = "transient_properties";

    /// The oldest systemd on which the session units were tried.
    pub const SYSTEMD_FLOOR: (u32, u32) = (255, 4);

    /// Whether a version such as `255.4-1ubuntu8` is not older than that.
    #[must_use]
    pub fn is_supported_systemd(version: &str) -> bool {
        let digits = |text: &str| {
            let end = text.find(|c: char| !c.is_ascii_digit());
            let (number, rest) = text.split_at(end.unwrap_or(text.len()));
            (number.parse().unwrap_or(0), rest.to_owned())
        };
        let (major, rest) = digits(version);
        // In `255-9` the second number is that of the package.
        let minor = rest.strip_prefix('.').map_or(0, |r| digits(r).0);
        (major, minor) >= SYSTEMD_FLOOR
    }

    /// The facts on which evidence rests. When one of them changes, the
    /// evidence counts no more.
    pub const JUDGED: [&str; 5] = [
        SYSTEMD_VERSION,
        BRANCH,
        CONTROLLERS,
        AGENT_VERSION,
        AGENT_FILE,
    ];
}

/// What the canary showed about one backend of this host (HOST-05). The
/// helper alone can write the file, and every account can read it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// The name of the backend.
    pub backend: String,
    /// Its kind.
    pub kind: BackendKind,
    /// The last result of each attempt.
    pub entries: Vec<EvidenceEntry>,
}

/// The last result of one attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceEntry {
    /// What a pass shows.
    pub protection: Protection,
    /// What was tried.
    pub attempt: Attempt,
    /// Whether the host held it off. A failure stays, so that nobody takes
    /// it for an attempt that was not made.
    pub passed: bool,
    /// What was seen.
    pub detail: String,
    /// When.
    pub at: Timestamp,
    /// The facts of the host then, by the names of [`fact::JUDGED`].
    pub facts: BTreeMap<String, Value>,
}

/// The answer to [`CheckHost`]: facts by name, see [`fact`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct HostFacts {
    pub facts: BTreeMap<String, Value>,
}

/// An operation and what it answers.
pub trait Call: Into<Operation> {
    /// The answer of a success.
    type Answer: Serialize + DeserializeOwned;
}

macro_rules! calls {
    ($( $op:ident => $answer:ty, )*) => { $(
        impl From<$op> for Operation {
            fn from(op: $op) -> Self {
                Self::$op(op)
            }
        }
        impl Call for $op {
            type Answer = $answer;
        }
    )* };
}

calls! {
    Ping => Pong,
    StartSession => Started,
    StopSession => Ended,
    DeleteSession => Ended,
    PlaceBootstrap => Placed,
    ListSessions => Listing,
    SessionStatus => StatusAnswer,
    SessionLogs => Lines,
    PrepareHome => HomePrepared,
    RemoveHome => HomeRemoved,
    Probe => Attempts,
    CheckHost => HostFacts,
}

/// The bytes of a reply. The id is null where none could be read.
pub fn encode_reply<A: Serialize>(id: Option<RequestId>, answer: &Result<A>) -> Result<Vec<u8>> {
    let unencodable = || {
        Error::new(
            ErrorCode::InternalUnexpected,
            "A helper reply has no frame.",
        )
    };
    let mut object = match answer {
        Ok(members) => match serde_json::to_value(members) {
            Ok(Value::Object(object)) => object,
            _ => return Err(unencodable()),
        },
        Err(error) => {
            let mut object = Map::new();
            let error =
                serde_json::to_value(ErrorObject::from(error)).map_err(|_| unencodable())?;
            object.insert("error".into(), error);
            object
        }
    };
    object.insert("protocol_version".into(), VERSION.into());
    object.insert("request_id".into(), id.map(|i| i.to_string()).into());
    frame::encode(&object).map_err(|_| unencodable())
}

/// Reads a reply. A reply to another request is no answer.
pub fn decode_reply<C: Call>(id: RequestId, body: &[u8]) -> Result<C::Answer> {
    let bad = || {
        Error::new(
            ErrorCode::LauncherUnavailable,
            "The launch helper gave no usable answer.",
        )
    };
    let mut object: Map<String, Value> = frame::decode(body).map_err(|_| bad())?;
    if object.remove("protocol_version") != Some(VERSION.into()) {
        return Err(bad());
    }
    let reply_id = object.remove("request_id");
    if let Some(error) = object.remove("error") {
        // A refusal before the id was read has none.
        if !matches!(&reply_id, None | Some(Value::Null)) && reply_id != Some(id.to_string().into())
        {
            return Err(bad());
        }
        let error: ErrorObject = serde_json::from_value(error).map_err(|_| bad())?;
        return Err(error.into());
    }
    if reply_id != Some(id.to_string().into()) {
        return Err(bad());
    }
    serde_json::from_value(Value::Object(object)).map_err(|_| bad())
}

/// The policy file of the helper, `/etc/openseat-studio/helper.toml`
/// (HLPR-03). With an unknown key the helper does not start.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Policy {
    /// The lowest uid that a session may have.
    pub min_uid: u32,
    /// The highest, or none.
    pub max_uid: Option<u32>,
    /// The groups of which an account needs one. Empty for no rule.
    pub allowed_groups: Vec<String>,
    /// The time for the bytes of one request and one reply.
    pub deadline: Duration,
    /// The most requests at once.
    pub max_concurrent: u32,
    /// The one account that may ask.
    pub peer_user: String,
    /// The largest processor limit of a request.
    pub profile_max_cpu: Option<Cpu>,
    /// The largest memory limit of a request.
    pub profile_max_memory: Option<Size>,
    /// The largest process limit of a request.
    pub profile_max_processes: Option<u32>,
    /// Whether containers may run as root. Nothing uses it before stage 3.
    pub allow_rootful_containers: bool,
    /// Where homes may be made and removed.
    pub home_roots: Vec<PathBuf>,
    /// Whether a missing home is made.
    pub create_missing_home: bool,
    /// Whether a home may be removed.
    pub allow_home_removal: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            min_uid: 1000,
            max_uid: None,
            allowed_groups: Vec::new(),
            deadline: Duration::secs(5),
            max_concurrent: 32,
            peer_user: names::PRODUCT.to_owned(),
            profile_max_cpu: None,
            profile_max_memory: None,
            profile_max_processes: None,
            allow_rootful_containers: false,
            home_roots: vec!["/home".into()],
            create_missing_home: false,
            allow_home_removal: false,
        }
    }
}

impl Policy {
    /// Reads and checks the file.
    pub fn parse(text: &str) -> Result<Self> {
        let bad =
            |what: String| Error::new(ErrorCode::ConfigBadValue, format!("helper.toml: {what}."));
        let policy: Self =
            toml::from_str(text).map_err(|e| bad(e.message().trim_end_matches('.').to_owned()))?;
        if policy.min_uid == 0 {
            return Err(bad("min_uid is never 0".into()));
        }
        if policy.max_uid.is_some_and(|max| max < policy.min_uid) {
            return Err(bad("max_uid is below min_uid".into()));
        }
        if policy.max_concurrent == 0
            || policy.deadline.millis() == 0
            || policy.peer_user.is_empty()
        {
            return Err(bad(
                "max_concurrent, deadline and peer_user cannot be empty or 0".into(),
            ));
        }
        let root_ok = |p: &PathBuf| p.is_absolute() && p.parent().is_some();
        if policy.home_roots.is_empty() || !policy.home_roots.iter().all(root_ok) {
            return Err(bad("home_roots needs absolute paths other than /".into()));
        }
        Ok(policy)
    }

    /// Refuses limits above the maxima of the operator. A limit that a
    /// request leaves out is above every maximum.
    pub fn admit(&self, r: &Resources) -> Result<()> {
        let limits = crate::catalogue::Limits {
            max_cpu: self.profile_max_cpu,
            max_memory: self.profile_max_memory,
            max_processes: self.profile_max_processes,
        };
        let profile = ResourceProfile {
            name: String::new(),
            cpu: r.cpu,
            memory: r.memory,
            processes: r.processes,
        };
        if limits.exceeded(&profile).is_empty() {
            Ok(())
        } else {
            Err(bad_request("profile"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn start() -> StartSession {
        let handle = Handle::parse("abcdefghijklmnop").unwrap();
        let session_id = SessionId::new();
        StartSession {
            backend: "host".into(),
            session_id,
            generation: 1,
            object_name: handle.object_name(1),
            user_name: "ada".into(),
            profile: Resources {
                cpu: Cpu::parse("0.5"),
                ..Default::default()
            },
            labels: Labels {
                installation_id: InstallationId::new(),
                session_id,
                generation: 1,
            },
            needs_shell: true,
            network: NetworkRule::Default,
            start_mark: StartMark::random().unwrap(),
            bootstrap: Bootstrap {
                launch_token: AgentSecretKind::Launch.random().unwrap(),
                server_address: "/run/openseat-studio/agent/agent.sock".into(),
                trust_anchor: String::new(),
                handle,
            },
        }
    }

    fn value(operation: Operation) -> Value {
        let bytes = Request {
            id: RequestId::new(),
            operation,
        }
        .encode()
        .unwrap();
        serde_json::from_slice(&bytes[4..]).unwrap()
    }

    fn code(value: &Value) -> ErrorCode {
        Request::decode(value.to_string().as_bytes())
            .unwrap_err()
            .1
            .code
    }

    #[test]
    fn versions_below_the_floor_are_not_supported() {
        for good in [
            "255.4-1ubuntu8.11",
            "255.4",
            "256-1",
            "257.9-1~deb13u1",
            "256",
        ] {
            assert!(fact::is_supported_systemd(good), "{good}");
        }
        for bad in ["255", "255-9", "255.3", "252-32.el9", "", "v256"] {
            assert!(!fact::is_supported_systemd(bad), "{bad}");
        }
    }

    #[test]
    fn a_request_reads_back() {
        let request = Request {
            id: RequestId::new(),
            operation: start().into(),
        };
        let bytes = request.encode().unwrap();
        assert_eq!(Request::decode(&bytes[4..]).unwrap(), request);
        assert_eq!(request.operation.deadline().as_secs(), 45);
    }

    /// The negative tests of the boundary (HLPR-01).
    #[test]
    fn a_request_carries_nothing_that_is_not_defined() {
        let good = value(start().into());
        assert!(Request::decode(good.to_string().as_bytes()).is_ok());
        for extra in [
            "uid",
            "gid",
            "home",
            "command",
            "args",
            "properties",
            "mounts",
            "podman_args",
        ] {
            let mut bad = good.clone();
            bad[extra] = json!(0);
            assert_eq!(code(&bad), ErrorCode::HelperBadRequest, "{extra}");
        }
        let mut nested = good.clone();
        nested["bootstrap"]["path"] = json!("/etc/shadow");
        assert_eq!(code(&nested), ErrorCode::HelperBadRequest);
        for missing in [
            "network",
            "needs_shell",
            "start_mark",
            "protocol_version",
            "op",
        ] {
            let mut bad = good.clone();
            bad.as_object_mut().unwrap().remove(missing);
            assert_eq!(code(&bad), ErrorCode::HelperBadRequest, "{missing}");
        }
        for (member, wrong) in [
            ("start_mark", json!(null)),
            ("start_mark", json!("")),
            ("start_mark", json!("0".repeat(31))),
            ("start_mark", json!("A".repeat(32))),
            ("user_name", json!("../root")),
            ("user_name", json!("")),
            ("user_name", json!("ada\n")),
            ("generation", json!(0)),
            ("generation", json!(2)),
            ("backend", json!("../x")),
            ("request_id", json!("1")),
            ("object_name", json!("sshd")),
            ("protocol_version", json!(2)),
            ("protocol_version", json!(0)),
            ("network", json!("allow_list")),
            ("op", json!("start_container")),
            ("profile", json!({"processes": 1})),
            ("profile", json!({"io": 1})),
        ] {
            let mut bad = good.clone();
            bad[member] = wrong.clone();
            assert_eq!(code(&bad), ErrorCode::HelperBadRequest, "{member} {wrong}");
        }
        let mut canary = good.clone();
        canary["bootstrap"]["launch_token"] = json!("canary");
        assert_eq!(code(&canary), ErrorCode::HelperBadRequest);
        let mut labels = good;
        labels["labels"]["session_id"] = json!(SessionId::new());
        assert_eq!(code(&labels), ErrorCode::HelperBadRequest);
    }

    #[test]
    fn a_stop_names_an_incarnation_and_a_short_grace() {
        let stop = StopSession {
            backend: "host".into(),
            generation: 1,
            object_name: Handle::parse("abcdefghijklmnop").unwrap().object_name(1),
            nonce: "n".into(),
            grace: Duration::secs(30),
        };
        assert!(Operation::from(stop.clone()).check().is_ok());
        assert!(
            Operation::from(StopSession {
                nonce: String::new(),
                ..stop.clone()
            })
            .check()
            .is_err()
        );
        assert!(
            Operation::from(StopSession {
                grace: Duration::secs(31),
                ..stop
            })
            .check()
            .is_err()
        );
    }

    #[test]
    fn a_reply_answers_its_own_request_only() {
        let id = RequestId::new();
        let pong = Pong {
            helper_version: "0.1.0".into(),
        };
        let bytes = encode_reply(Some(id), &Ok(pong.clone())).unwrap();
        assert_eq!(decode_reply::<Ping>(id, &bytes[4..]).unwrap(), pong);
        assert_eq!(
            decode_reply::<Ping>(RequestId::new(), &bytes[4..])
                .unwrap_err()
                .code,
            ErrorCode::LauncherUnavailable
        );
        let refusal = bad_request("members");
        let bytes = encode_reply::<Pong>(Some(id), &Err(refusal.clone())).unwrap();
        assert_eq!(decode_reply::<Ping>(id, &bytes[4..]).unwrap_err(), refusal);
    }

    #[test]
    fn a_secret_is_in_no_debug_text() {
        let start = start();
        let token = start.bootstrap.launch_token.expose().to_owned();
        assert!(!format!("{:?}", Operation::from(start)).contains(&token));
    }

    #[test]
    fn the_policy_file_is_strict() {
        assert_eq!(Policy::parse("").unwrap(), Policy::default());
        let policy = Policy::parse("max_uid = 5000\nprofile_max_cpu = \"2\"").unwrap();
        assert!(
            policy
                .admit(&Resources {
                    cpu: Cpu::parse("2"),
                    ..Default::default()
                })
                .is_ok()
        );
        assert!(
            policy
                .admit(&Resources {
                    cpu: Cpu::parse("3"),
                    ..Default::default()
                })
                .is_err()
        );
        assert!(policy.admit(&Resources::default()).is_err());
        for bad in [
            "min_uid = 0",
            "max_uid = 10",
            "home_roots = []",
            "home_roots = [\"/\"]",
            "home_roots = [\"home\"]",
            "colour = 1",
            "max_concurrent = 0",
        ] {
            assert_eq!(
                Policy::parse(bad).unwrap_err().code,
                ErrorCode::ConfigBadValue,
                "{bad}"
            );
        }
    }
}
