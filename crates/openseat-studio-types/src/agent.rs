//! The protocol between the server and the agent of a session (AGNT-02 to
//! AGNT-04). The control stream carries frames in the framing of
//! [`crate::frame`]; each data stream begins with a [`StreamOpen`] and a
//! [`StreamResult`] and is raw bytes after them.

use crate::Handle;
use crate::endpoint::{AgentUrl, certificates};
use crate::error::{Error, ErrorCode, Result};
use crate::frame;
use crate::hooks::{HOOKS_VERSION, Hook, HookOutcome, HookPoint, digest};
use crate::id::{RequestId, SessionId};
use crate::launcher::{BootstrapMaterial, Plan};
use crate::secret::{AgentSecretKind, Secret};
use crate::session_type::Cwd;
use crate::time::Timestamp;
use crate::units::{Duration, Size};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// The protocol versions that this build speaks, the highest first.
pub const VERSIONS: [u32; 1] = [1];
/// The highest value of `agent.max_streams`. The limit of the multiplexer
/// lies above it on both ends, because the connection ends where that one is
/// passed (X-28).
pub const MAX_STREAMS: u32 = 4096;

/// The longest `detail` of a readiness report, in characters.
pub const MAX_DETAIL: usize = 200;
/// The most text in one `log` frame, in bytes.
pub const MAX_LOG_FRAME: usize = 64 * 1024;

/// The close codes of the WebSocket.
pub mod close {
    /// The Studio or the session stops.
    pub const NORMAL: u16 = 1000;
    /// The Studio restarts, or the other side went silent.
    pub const GOING_AWAY: u16 = 1001;
    /// A frame or a message broke the protocol.
    pub const PROTOCOL: u16 = 1002;
    /// A refusal after the upgrade.
    pub const REFUSED: u16 = 1008;
    /// A message was too long.
    pub const TOO_BIG: u16 = 1009;
    /// The Studio failed.
    pub const INTERNAL: u16 = 1011;
}

/// The error of a peer that broke the protocol.
#[must_use]
pub fn protocol_error(what: &str) -> Error {
    Error::new(
        ErrorCode::AgentProtocolError,
        format!("The agent connection broke the protocol: {what}."),
    )
}

/// The highest version that both sides speak.
pub fn choose_version(offered: &[u32]) -> Result<u32> {
    VERSIONS
        .into_iter()
        .find(|v| offered.contains(v))
        .ok_or_else(|| Error::of(ErrorCode::AgentVersionUnsupported))
}

/// The first frame of a connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// The versions that the agent speaks, the highest first.
    pub protocol_versions: Vec<u32>,
    /// The version of the program.
    pub agent_version: String,
    /// The session of the agent.
    pub session_id: SessionId,
    /// Its generation.
    pub generation: u32,
    /// Its handle.
    pub handle: Handle,
    /// When the agent process began.
    pub started_at: Timestamp,
    /// Whether this process has received a plan.
    pub has_plan: bool,
    /// What it can do beyond version 1.
    #[serde(default)]
    pub features: Vec<String>,
}

/// A credential for later connections.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    /// The secret.
    pub secret: Secret,
    /// When the Studio will replace it.
    pub rotate_at: Timestamp,
    /// When it ends.
    pub expires_at: Timestamp,
}

/// The bounds of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelLimits {
    /// Open data streams.
    pub max_streams: u32,
    /// The body of a frame.
    pub max_frame: Size,
    /// A WebSocket message.
    pub max_message: Size,
}

/// The answer to a [`Hello`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    /// The version of every later frame.
    pub protocol_version: u32,
    /// The first session credential, after a launch token only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<Credential>,
    /// The time between two heartbeats.
    pub heartbeat_interval: Duration,
    /// How many may be missing.
    pub heartbeat_misses: u32,
    /// The time between two activity reports.
    pub activity_interval: Duration,
    /// The longest time between two port reports.
    pub ports_interval: Duration,
    /// The size of each log ring of the agent.
    pub log_ring_bytes: Size,
    /// The bounds.
    pub limits: ChannelLimits,
    /// The time of the server.
    pub server_time: Timestamp,
    /// Whether other accounts share the loopback address of the session.
    /// Without the member the agent takes the careful reading.
    #[serde(default = "yes")]
    pub shared_loopback: bool,
    /// What the SSH server of the agent follows. Absent where SSH is refused,
    /// and then the agent opens no such stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshRules>,
}

/// The rules of the SSH server of an agent (SSH-02, SSH-03).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshRules {
    /// The one user name that is let in, compared as it stands.
    pub user: String,
    /// Whether the key agent of the client may be forwarded.
    pub agent_forwarding: bool,
    /// Whether a channel may lead to a listener of the session.
    pub allow_direct_tcpip: bool,
    /// The most channels of one connection.
    pub max_channels: u32,
    /// How long a client may take to sign in.
    pub auth_timeout: Duration,
    /// How long a connection may carry nothing in its channels.
    pub idle_timeout: Option<Duration>,
}

const fn yes() -> bool {
    true
}

/// A readiness report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct ReadyReport {
    pub seq: u64,
    pub since: Timestamp,
    #[serde(default)]
    pub detail: String,
}

/// Raw signals of activity. An absent member is an unknown signal and never
/// a zero.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct ActivityReport {
    pub seq: u64,
    pub last_stream_activity_at: Option<Timestamp>,
    pub open_streams: u32,
    pub terminal_input_at: Option<Timestamp>,
    #[serde(default)]
    pub ssh_input_at: Option<Timestamp>,
    pub child_cpu_ms_delta: u64,
    pub established_connections: u32,
    #[serde(default)]
    pub cgroup_cpu_ms_delta: Option<u64>,
    #[serde(default)]
    pub product_busy: Option<bool>,
}

/// Whose a listener is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerRole {
    /// A program of the person.
    #[default]
    Program,
    /// The editor or notebook of the session.
    Product,
    /// A part of the Studio in the session.
    Studio,
}

/// A listener of the session user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum PortListener {
    Tcp {
        address: std::net::IpAddr,
        port: u16,
        #[serde(default)]
        role: ListenerRole,
    },
    Unix {
        path: PathBuf,
        #[serde(default)]
        role: ListenerRole,
    },
}

/// The whole list of listeners.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct PortsReport {
    pub seq: u64,
    pub listeners: Vec<PortListener>,
}

/// The stream of a line in the agent's own ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum AgentLogStream {
    Stdout,
    Stderr,
    Log,
}

/// Lines of the agent itself. No line of a product is ever in it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct LogReport {
    pub seq: u64,
    pub source: AgentLogSource,
    pub stream: AgentLogStream,
    pub lines: Vec<String>,
}

/// The one source of a `log` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum AgentLogSource {
    Agent,
}

/// How a product ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitReport {
    /// The number of the report.
    pub seq: u64,
    /// The exit code.
    pub code: Option<i32>,
    /// The name of the signal.
    pub signal: Option<String>,
    /// Why the agent itself ended the product.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<ExitReason>,
}

/// Why the agent ended a product.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitReason {
    /// It did not become ready in time.
    ReadinessTimeout,
}

/// A number and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Seq {
    pub seq: u64,
}

/// Ask the product to end.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct StopOrder {
    pub signal: String,
    pub grace: Duration,
    /// How many stop hooks follow. The agent stays for them after the
    /// product has ended.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub stop_hooks: u32,
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde wants it so")]
const fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// What an agent says in `hello.features` when it can run hooks.
pub const SESSION_HOOKS: &str = "session_hooks";

/// Runs one hook (HOOK-05). The words are read as text, because the agent
/// answers one that it does not know with a result and not with the end of
/// the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookRun {
    /// The version of the frame.
    pub hook_version: u32,
    /// True: an agent that does not know the frame closes the connection.
    pub critical: bool,
    /// `start` or `stop`.
    pub point: String,
    /// The place in the list of the point.
    pub index: u32,
    /// The digest of the command.
    pub digest: String,
    /// The program and its arguments.
    pub command: Vec<String>,
    /// What the operator adds to the environment.
    pub env: BTreeMap<String, String>,
    /// `home` or `workspace`.
    pub cwd: String,
    /// How long it may take.
    pub timeout: Duration,
    /// `fail` or `warn`.
    pub on_failure: String,
}

impl HookRun {
    /// The frame of a hook, which may take at most this long.
    #[must_use]
    pub fn of(hook: &Hook, point: HookPoint, index: usize, most: Duration) -> Self {
        Self {
            hook_version: HOOKS_VERSION,
            critical: true,
            point: point.to_string(),
            index: u32::try_from(index).unwrap_or(u32::MAX),
            digest: digest(&hook.command),
            command: hook.command.clone(),
            env: hook.env.clone(),
            cwd: match hook.cwd {
                Cwd::Home => "home",
                Cwd::Workspace => "workspace",
            }
            .to_owned(),
            timeout: if hook.timeout.std() < most.std() {
                hook.timeout
            } else {
                most
            },
            on_failure: hook.on_failure.to_string(),
        }
    }

    /// The identity that it names.
    #[must_use]
    pub fn identity(&self) -> String {
        format!("{}[{}] sha256:{}", self.point, self.index, self.digest)
    }
}

/// How a hook ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookResult {
    /// The number of the report.
    pub seq: u64,
    /// The version of the frame.
    pub hook_version: u32,
    /// The point, as it was named.
    pub point: String,
    /// The place, as it was named.
    pub index: u32,
    /// The digest, as it was named.
    pub digest: String,
    /// How it ended.
    pub outcome: HookOutcome,
    /// The exit code.
    pub exit_code: Option<i32>,
    /// The name of the signal that ended it.
    pub signal: Option<String>,
    /// What it printed, at most [`crate::hooks::MAX_HOOK_OUTPUT`].
    pub output: String,
    /// Whether it printed more.
    pub output_truncated: bool,
    /// How much of it is not here, in bytes.
    pub output_dropped_bytes: u64,
}

impl HookResult {
    /// The identity that it names.
    #[must_use]
    pub fn identity(&self) -> String {
        format!("{}[{}] sha256:{}", self.point, self.index, self.digest)
    }
}

/// The next credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Rotation {
    pub credential: Credential,
    pub valid_from: Timestamp,
}

/// The end of a connection. `code` is a registered code or `normal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Close {
    pub code: String,
    pub reason: String,
}

/// The public host key of the generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshHostKey {
    /// The number of the report.
    pub seq: u64,
    /// The key as one line, `ssh-ed25519 <base64>`.
    pub public_key: String,
}

/// The longest name in an [`SshEvent`], in characters.
pub const MAX_SSH_USER: usize = 64;

/// What happened on an SSH connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshEvent {
    /// The number of the report.
    pub seq: u64,
    /// The request id of the stream.
    pub request_id: RequestId,
    /// What it was.
    pub event: SshHappened,
    /// The code of a refusal.
    pub code: Option<ErrorCode>,
    /// The kind of channel or request that was refused.
    pub channel: Option<String>,
    /// The user name that the client gave, cut at [`MAX_SSH_USER`].
    pub ssh_user: Option<String>,
}

/// The kinds of an [`SshEvent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshHappened {
    /// The client signed in.
    Authenticated,
    /// The connection or a channel of it was refused.
    Refused,
    /// The connection ended.
    Closed,
}

/// A frame from the agent to the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum AgentFrame {
    Hello(Hello),
    Ready(ReadyReport),
    NotReady(ReadyReport),
    Activity(ActivityReport),
    Ports(PortsReport),
    Log(LogReport),
    Exit(ExitReport),
    Heartbeat(Seq),
    CredentialAck {},
    SshHostKey(SshHostKey),
    SshEvent(SshEvent),
    HookResult(HookResult),
    Close(Close),
}

impl AgentFrame {
    const TYPES: &'static [&'static str] = &[
        "hello",
        "ready",
        "not_ready",
        "activity",
        "ports",
        "log",
        "exit",
        "heartbeat",
        "credential_ack",
        "ssh_host_key",
        "ssh_event",
        "hook_result",
        "close",
    ];

    /// The number of a report. The server handles a report only when its
    /// number is above every number of the same agent process before it.
    #[must_use]
    pub const fn seq(&self) -> Option<u64> {
        match self {
            Self::Ready(r) | Self::NotReady(r) => Some(r.seq),
            Self::Activity(r) => Some(r.seq),
            Self::Ports(r) => Some(r.seq),
            Self::Log(r) => Some(r.seq),
            Self::Exit(r) => Some(r.seq),
            Self::Heartbeat(r) => Some(r.seq),
            Self::SshHostKey(r) => Some(r.seq),
            Self::SshEvent(r) => Some(r.seq),
            Self::HookResult(r) => Some(r.seq),
            Self::Hello(_) | Self::CredentialAck {} | Self::Close(_) => None,
        }
    }
}

/// A frame from the server to the agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum ServerFrame {
    Welcome(Box<Welcome>),
    Plan(Box<Plan>),
    HeartbeatAck(Seq),
    Stop(StopOrder),
    HookRun(Box<HookRun>),
    RotateCredential(Box<Rotation>),
    Close(Close),
}

impl ServerFrame {
    const TYPES: &'static [&'static str] = &[
        "welcome",
        "plan",
        "heartbeat_ack",
        "stop",
        "hook_run",
        "rotate_credential",
        "close",
    ];
}

/// What a control stream carries in one direction.
pub trait ControlFrame: Serialize + DeserializeOwned {
    /// The frame types of the direction.
    const KNOWN: &'static [&'static str];
}

impl ControlFrame for AgentFrame {
    const KNOWN: &'static [&'static str] = Self::TYPES;
}
impl ControlFrame for ServerFrame {
    const KNOWN: &'static [&'static str] = Self::TYPES;
}

/// The bytes of a control frame.
pub fn encode<F: ControlFrame>(version: u32, frame: &F) -> Result<Vec<u8>> {
    encode_versioned(version, frame)
}

fn encode_versioned<T: Serialize>(version: u32, value: &T) -> Result<Vec<u8>> {
    let mut value =
        serde_json::to_value(value).map_err(|_| protocol_error("a frame has no JSON form"))?;
    if let Some(object) = value.as_object_mut() {
        object.insert("v".to_owned(), version.into());
    }
    frame::encode(&value).map_err(|e| protocol_error(&e.to_string()))
}

/// Reads the body of a control frame. `Ok(None)` is a frame of an unknown
/// type that may be ignored.
pub fn decode<F: ControlFrame>(version: u32, body: &[u8]) -> Result<Option<F>> {
    let object: Map<String, Value> =
        frame::decode(body).map_err(|e| protocol_error(&e.to_string()))?;
    if object.get("v").and_then(Value::as_u64) != Some(version.into()) {
        return Err(protocol_error("a frame has another version"));
    }
    let kind = object
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| protocol_error("a frame has no type"))?;
    if !F::KNOWN.contains(&kind) {
        return if object.get("critical") == Some(&Value::Bool(true)) {
            Err(protocol_error("a critical frame has an unknown type"))
        } else {
            Ok(None)
        };
    }
    let kind = kind.to_owned();
    serde_json::from_value(Value::Object(object))
        .map(Some)
        .map_err(|_| protocol_error(&format!("a frame of the type {kind} has wrong members")))
}

/// What a data stream leads to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum StreamTarget {
    /// A port on the loopback address.
    Tcp {
        /// Exactly `127.0.0.1` or `::1`.
        host: String,
        /// The port.
        port: u16,
    },
    /// A socket of the session.
    Unix {
        /// An absolute path.
        path: PathBuf,
    },
    /// The login shell on a terminal, or its new size.
    Pty(PtyTarget),
    /// A log ring of the agent.
    Log {
        /// Which ring.
        source: LogRing,
        /// How much of the past to send.
        tail_bytes: u64,
        /// Whether to go on.
        follow: bool,
    },
    /// The SSH server of the agent.
    Ssh {},
}

/// The target of a `pty` stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PtyTarget {
    /// Another size for an open terminal.
    Resize {
        /// The request id of the terminal's stream.
        resize: RequestId,
        /// Rows.
        rows: u16,
        /// Columns.
        cols: u16,
    },
    /// A new terminal.
    Open {
        /// Rows.
        rows: u16,
        /// Columns.
        cols: u16,
        /// The terminal type.
        term: String,
    },
}

/// A log ring of the agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogRing {
    /// The agent's own lines.
    Agent,
    /// The output of the product.
    Runtime,
}

/// The first frame of a data stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamOpen {
    /// Where it leads.
    pub target: StreamTarget,
    /// The request that needs it.
    pub request_id: RequestId,
}

/// The kinds of a data stream.
pub const STREAM_KINDS: [&str; 5] = ["tcp", "unix", "pty", "log", "ssh"];

/// Why an agent opened no stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    /// The rules forbid the target.
    TargetNotAllowed,
    /// The target cannot be read.
    BadTarget,
    /// Nothing listens there.
    ConnectFailed,
    /// Too many streams are open.
    LimitReached,
    /// The kind is outside [`STREAM_KINDS`].
    KindUnsupported,
}

impl RefusalReason {
    /// The word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TargetNotAllowed => "target_not_allowed",
            Self::BadTarget => "bad_target",
            Self::ConnectFailed => "connect_failed",
            Self::LimitReached => "limit_reached",
            Self::KindUnsupported => "kind_unsupported",
        }
    }
}

impl StreamOpen {
    /// The bytes of the frame.
    pub fn encode(&self, version: u32) -> Result<Vec<u8>> {
        let mut value = serde_json::to_value(&self.target)
            .map_err(|_| protocol_error("a stream target has no JSON form"))?;
        if let Some(object) = value.as_object_mut() {
            object.insert("type".into(), "stream_open".into());
            object.insert("request_id".into(), self.request_id.to_string().into());
        }
        encode_versioned(version, &value)
    }

    /// Reads the body of the frame, or says why the stream is refused.
    pub fn decode(body: &[u8]) -> std::result::Result<Self, RefusalReason> {
        let mut object: Map<String, Value> =
            frame::decode(body).map_err(|_| RefusalReason::BadTarget)?;
        if object.get("type").and_then(Value::as_str) != Some("stream_open") {
            return Err(RefusalReason::BadTarget);
        }
        let kind = object
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !STREAM_KINDS.contains(&kind) {
            return Err(RefusalReason::KindUnsupported);
        }
        let request_id = object
            .get("request_id")
            .and_then(Value::as_str)
            .and_then(|t| RequestId::parse(t).ok())
            .ok_or(RefusalReason::BadTarget)?;
        object.retain(|k, _| k == "kind" || k == "target");
        let target =
            serde_json::from_value(Value::Object(object)).map_err(|_| RefusalReason::BadTarget)?;
        Ok(Self { target, request_id })
    }
}

/// The answer to a [`StreamOpen`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamResult {
    /// Whether the stream is open.
    pub ok: bool,
    /// The code of a refusal: always `agent.stream_refused`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ErrorCode>,
    /// Why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<RefusalReason>,
}

impl StreamResult {
    /// The stream is open.
    pub const OPEN: Self = Self {
        ok: true,
        code: None,
        reason: None,
    };

    /// The stream is refused.
    #[must_use]
    pub const fn refused(reason: RefusalReason) -> Self {
        Self {
            ok: false,
            code: Some(ErrorCode::AgentStreamRefused),
            reason: Some(reason),
        }
    }

    /// The bytes of the frame.
    pub fn encode(&self, version: u32) -> Result<Vec<u8>> {
        let mut value =
            serde_json::to_value(self).map_err(|_| protocol_error("a result has no JSON form"))?;
        if let Some(object) = value.as_object_mut() {
            object.insert("type".into(), "stream_result".into());
        }
        encode_versioned(version, &value)
    }

    /// Reads the body of the frame.
    pub fn decode(body: &[u8]) -> Result<Self> {
        let value: Value = frame::decode(body).map_err(|e| protocol_error(&e.to_string()))?;
        if value.get("type").and_then(Value::as_str) != Some("stream_result") {
            return Err(protocol_error("a stream has no result"));
        }
        serde_json::from_value(value)
            .map_err(|_| protocol_error("a stream result has wrong members"))
    }
}

/// Where an agent dials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dial {
    /// A URL.
    Url(String),
    /// A Unix socket.
    Socket(PathBuf),
}

/// The bootstrap file that a backend places for the agent (AGNT-01). It has
/// no `Debug`, because it holds the launch token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapFile {
    /// The launch token, or the word `canary`.
    pub launch_token: Secret,
    /// The session.
    pub session_id: SessionId,
    /// The generation.
    pub generation: u32,
    /// The handle.
    pub handle: Handle,
    /// The certificate authority for a URL. Empty for a socket.
    pub trust_anchor: String,
    /// The address, where it is a URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The address, where it is a socket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_socket: Option<PathBuf>,
    /// How much memory the canary takes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_memory_bytes: Option<u64>,
}

/// The word in place of a launch token that turns an agent into a canary.
pub const CANARY_TOKEN: &str = "canary";

/// What a canary writes for the helper (AGNT-06). It judges nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryReport {
    /// The user of the agent.
    pub uid: u32,
    /// Its group.
    pub gid: u32,
    /// Its further groups.
    pub groups: Vec<u32>,
    /// The value of the variable, where it is set.
    pub xdg_runtime_dir: Option<String>,
    /// A UDP socket to an address outside.
    pub connect: CanaryAttempt,
    /// A question to the resolvers of the host.
    pub resolve: CanaryAttempt,
    /// The child that takes more memory than it may.
    pub memory: CanaryMemory,
}

/// How an attempt of the canary went.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum CanaryAttempt {
    Failed,
    Succeeded,
}

/// What became of the child that takes memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryMemory {
    /// A signal ended it.
    Killed,
    /// It had not finished when its time was over.
    Held,
    /// It wrote every byte.
    Exceeded,
}

impl From<&BootstrapMaterial> for BootstrapFile {
    fn from(m: &BootstrapMaterial) -> Self {
        let socket = m.server_address.starts_with('/');
        Self {
            launch_token: m.launch_token.clone(),
            session_id: m.session_id,
            generation: m.generation,
            handle: m.handle.clone(),
            trust_anchor: m.trust_anchor.clone(),
            url: (!socket).then(|| m.server_address.clone()),
            unix_socket: socket.then(|| m.server_address.clone().into()),
            canary_memory_bytes: None,
        }
    }
}

/// The longest bootstrap file that is read. The certificates are the most of
/// it, at 64 KiB, and JSON writes the end of each line with two characters.
pub const MAX_BOOTSTRAP: u64 = 192 * 1024;

impl BootstrapFile {
    /// Reads and checks the file. A URL that cannot be dialled and a trust
    /// anchor that holds no certificate are named by their members.
    pub fn parse(text: &str) -> Result<Self> {
        let refuse = |what: &str| Error::new(ErrorCode::AgentLaunchTokenInvalid, what);
        let bad = || refuse("The bootstrap file is not valid.");
        let file: Self = serde_json::from_str(text).map_err(|_| bad())?;
        if let Some(url) = &file.url {
            if AgentUrl::parse(url).is_none() {
                return Err(refuse(
                    "The bootstrap file is not valid: its member url is no https URL without a user, a query and a fragment.",
                ));
            }
            if let Err(what) = certificates(&file.trust_anchor) {
                return Err(refuse(&format!(
                    "The bootstrap file is not valid: its member trust_anchor {what}."
                )));
            }
        }
        let canary = file.is_canary();
        let good = file.generation > 0
            && file.url.is_some() != file.unix_socket.is_some()
            && (canary
                || AgentSecretKind::of(file.launch_token.expose())
                    == Some(AgentSecretKind::Launch))
            && (canary || file.canary_memory_bytes.is_none());
        good.then_some(file).ok_or_else(bad)
    }

    /// Whether the agent is a canary: it dials nobody.
    #[must_use]
    pub fn is_canary(&self) -> bool {
        self.launch_token.expose() == CANARY_TOKEN
    }

    /// Where to dial.
    #[must_use]
    pub fn dial(&self) -> Option<Dial> {
        self.unix_socket
            .clone()
            .map(Dial::Socket)
            .or_else(|| self.url.clone().map(Dial::Url))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn body(bytes: &[u8]) -> &[u8] {
        frame::split(bytes).unwrap().unwrap().0
    }

    /// AT-SESS-11-1: the first two frames as the protocol writes them.
    #[test]
    fn hello_and_welcome_have_their_members() {
        let hello = AgentFrame::Hello(Hello {
            protocol_versions: vec![1],
            agent_version: "0.1.0".into(),
            session_id: SessionId::new(),
            generation: 1,
            handle: Handle::random().unwrap(),
            started_at: Timestamp::from_millis(0),
            has_plan: false,
            features: vec![],
        });
        let bytes = encode(1, &hello).unwrap();
        let value: Value = serde_json::from_slice(body(&bytes)).unwrap();
        assert_eq!(value["v"], 1);
        assert_eq!(value["type"], "hello");
        assert_eq!(value.as_object().unwrap().len(), 10);
        assert_eq!(decode::<AgentFrame>(1, body(&bytes)).unwrap(), Some(hello));

        let welcome = json!({
            "v": 1, "type": "welcome", "protocol_version": 1,
            "heartbeat_interval": "10s", "heartbeat_misses": 3,
            "activity_interval": "30s", "ports_interval": "5s", "log_ring_bytes": "4MiB",
            "limits": {"max_streams": 256, "max_frame": "1MiB", "max_message": "4MiB"},
            "server_time": "2026-12-25T00:00:00.000Z", "a_later_member": 1
        });
        let frame = decode::<ServerFrame>(1, welcome.to_string().as_bytes())
            .unwrap()
            .unwrap();
        let ServerFrame::Welcome(welcome) = frame else {
            panic!("not a welcome")
        };
        assert!(
            welcome.shared_loopback,
            "an unknown loopback is taken as shared"
        );
        assert!(welcome.credential.is_none());
        assert!(welcome.ssh.is_none(), "SSH is offered in so many words");
    }

    #[test]
    fn unknown_types_are_ignored_unless_critical() {
        let ignored = json!({"v": 1, "type": "weather", "seq": 1}).to_string();
        assert_eq!(decode::<AgentFrame>(1, ignored.as_bytes()).unwrap(), None);
        for bad in [
            json!({"v": 1, "type": "weather", "critical": true}),
            json!({"v": 2, "type": "heartbeat", "seq": 1}),
            json!({"type": "heartbeat", "seq": 1}),
            json!({"v": 1}),
            json!({"v": 1, "type": "heartbeat"}),
            json!([]),
        ] {
            let error = decode::<AgentFrame>(1, bad.to_string().as_bytes()).unwrap_err();
            assert_eq!(error.code, ErrorCode::AgentProtocolError, "{bad}");
        }
        // A frame of the other direction is no frame of this one.
        let stop = json!({"v": 1, "type": "stop", "signal": "SIGTERM", "grace": "5s"}).to_string();
        assert_eq!(decode::<AgentFrame>(1, stop.as_bytes()).unwrap(), None);
    }

    #[test]
    fn every_known_type_is_a_variant() {
        for kind in AgentFrame::TYPES {
            let text = json!({"type": kind}).to_string();
            if let Err(e) = serde_json::from_str::<AgentFrame>(&text) {
                assert!(e.to_string().contains("missing field"), "{kind}: {e}");
            }
        }
        for kind in ServerFrame::TYPES {
            let error = serde_json::from_str::<ServerFrame>(&json!({"type": kind}).to_string());
            assert!(
                error.unwrap_err().to_string().contains("missing field"),
                "{kind}"
            );
        }
    }

    #[test]
    fn a_credential_is_not_printed() {
        let secret = AgentSecretKind::Session.random().unwrap();
        let credential = Credential {
            secret: secret.clone(),
            rotate_at: Timestamp::from_millis(0),
            expires_at: Timestamp::from_millis(0),
        };
        assert!(!format!("{credential:?}").contains(secret.expose()));
        assert!(
            serde_json::to_string(&credential)
                .unwrap()
                .contains(secret.expose())
        );
    }

    #[test]
    fn streams_open_as_the_protocol_writes_them() {
        let open = StreamOpen {
            target: StreamTarget::Tcp {
                host: "127.0.0.1".into(),
                port: 8080,
            },
            request_id: RequestId::new(),
        };
        let bytes = open.encode(1).unwrap();
        let value: Value = serde_json::from_slice(body(&bytes)).unwrap();
        assert_eq!(
            value,
            json!({"v": 1, "type": "stream_open", "kind": "tcp",
                   "target": {"host": "127.0.0.1", "port": 8080},
                   "request_id": open.request_id.to_string()})
        );
        assert_eq!(StreamOpen::decode(body(&bytes)).unwrap(), open);

        let id = RequestId::new().to_string();
        let read = |kind: &str, target: Value| {
            let v = json!({"v": 1, "type": "stream_open", "kind": kind, "target": target, "request_id": id});
            StreamOpen::decode(v.to_string().as_bytes())
        };
        assert!(matches!(
            read("pty", json!({"resize": id, "rows": 1, "cols": 2}))
                .unwrap()
                .target,
            StreamTarget::Pty(PtyTarget::Resize { .. })
        ));
        // The SSH server takes no argument.
        assert_eq!(read("ssh", json!({})).unwrap().target, StreamTarget::Ssh {});
        assert_eq!(read("ssh", Value::Null), Err(RefusalReason::BadTarget));
        assert_eq!(read("udp", json!({})), Err(RefusalReason::KindUnsupported));
        assert_eq!(
            read("tcp", json!({"host": "::1"})),
            Err(RefusalReason::BadTarget)
        );
        assert_eq!(
            read("tcp", json!({"host": "::1", "port": 70000})),
            Err(RefusalReason::BadTarget)
        );
    }

    #[test]
    fn a_refusal_carries_the_code_and_the_word() {
        let bytes = StreamResult::refused(RefusalReason::TargetNotAllowed)
            .encode(1)
            .unwrap();
        let value: Value = serde_json::from_slice(body(&bytes)).unwrap();
        assert_eq!(
            value,
            json!({"v": 1, "type": "stream_result", "ok": false,
                   "code": "agent.stream_refused", "reason": "target_not_allowed"})
        );
        assert_eq!(
            StreamResult::decode(body(&StreamResult::OPEN.encode(1).unwrap())).unwrap(),
            StreamResult::OPEN
        );
    }

    #[test]
    fn a_bootstrap_file_names_one_address_and_a_launch_token() {
        let material = BootstrapMaterial {
            launch_token: AgentSecretKind::Launch.random().unwrap(),
            server_address: "/run/openseat-studio/agent/agent.sock".into(),
            trust_anchor: String::new(),
            session_id: SessionId::new(),
            generation: 1,
            handle: Handle::random().unwrap(),
        };
        let mut value = serde_json::to_value(BootstrapFile::from(&material)).unwrap();
        let file = BootstrapFile::parse(&value.to_string()).ok().unwrap();
        assert_eq!(
            file.dial(),
            Some(Dial::Socket(material.server_address.clone().into()))
        );
        value["url"] = "https://studio.example.com/x".into();
        value["trust_anchor"] = ANCHOR.into();
        assert!(BootstrapFile::parse(&value.to_string()).is_err());
        value.as_object_mut().unwrap().remove("url");
        value["launch_token"] = AgentSecretKind::Session.random().unwrap().expose().into();
        assert!(BootstrapFile::parse(&value.to_string()).is_err());
        value["launch_token"] = CANARY_TOKEN.into();
        assert!(BootstrapFile::parse(&value.to_string()).is_ok_and(|f| f.is_canary()));
    }

    /// 90 bytes that begin like a certificate.
    const ANCHOR: &str = "-----BEGIN CERTIFICATE-----\nMAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH\nBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH\n-----END CERTIFICATE-----\n";

    /// AT-SESS-02, the broken materials: each names its member.
    #[test]
    fn a_url_comes_with_its_trust_anchor() {
        let material = BootstrapMaterial {
            launch_token: AgentSecretKind::Launch.random().unwrap(),
            server_address: "https://studio.example.com/x".into(),
            trust_anchor: ANCHOR.into(),
            session_id: SessionId::new(),
            generation: 1,
            handle: Handle::random().unwrap(),
        };
        let good = serde_json::to_value(BootstrapFile::from(&material)).unwrap();
        let file = BootstrapFile::parse(&good.to_string()).ok().unwrap();
        assert_eq!(
            file.dial(),
            Some(Dial::Url(material.server_address.clone()))
        );
        for (member, value) in [
            ("url", "wss://studio.example.com/x"),
            ("url", "http://studio.example.com/x"),
            ("url", "https://ada@studio.example.com/x"),
            ("url", "https://studio.example.com/x?a"),
            ("trust_anchor", ""),
            ("trust_anchor", "none"),
        ] {
            let mut bad = good.clone();
            bad[member] = value.into();
            let error = BootstrapFile::parse(&bad.to_string()).err().unwrap();
            assert!(error.message.contains(member), "{}", error.message);
        }
    }

    #[test]
    fn versions_are_negotiated() {
        assert_eq!(choose_version(&[2, 1]).unwrap(), 1);
        assert_eq!(
            choose_version(&[2]).unwrap_err().code,
            ErrorCode::AgentVersionUnsupported
        );
    }
}
