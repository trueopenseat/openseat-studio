//! The commands that ask a server over its API. The help of each names its
//! operation in brackets.

mod files;
mod http;
mod login;
pub mod show;
mod ssh;

use crate::output::{Failure, Form, Result, can_ask, confirm, say, say_json};
use files::{Credentials, token_of_env};
use http::{Client, Request};
use openseat_studio_types::api::{
    ExplainPolicy, LogSource, MAX_LIMIT, PolicyView, SessionView, SharePort, StartSession,
};
use openseat_studio_types::audit::{AuditEvent, AuditKind, Outcome, SubjectKind, decided_under};
use openseat_studio_types::authz::Scope;
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::id::{AuditEventId, PortGrantId, SessionId, SignInSessionId, UserId};
use openseat_studio_types::secret::ApiTokenId;
use openseat_studio_types::session::{Environment, SessionState};
use openseat_studio_types::sharing::{Audience, parse_port};
use openseat_studio_types::time::Timestamp;
use openseat_studio_types::units::Duration;
use serde::de::DeserializeOwned;
use std::io::{IsTerminal, Write};

/// The options of every client command.
#[derive(clap::Args)]
pub struct Options {
    /// The address of the server.
    #[arg(long, global = true, value_name = "URL")]
    server: Option<String>,
    /// The profile of the client configuration that names the server.
    #[arg(long, global = true, value_name = "NAME", conflicts_with = "server")]
    profile: Option<String>,
    /// The form of the answer.
    #[arg(long, global = true, value_name = "FORM", value_parser = ["json"])]
    output: Option<String>,
    /// The same as --output json.
    #[arg(long, global = true)]
    json: bool,
}

impl Options {
    /// Whether the command line names a server.
    #[cfg(feature = "server")]
    pub const fn names_a_server(&self) -> bool {
        self.server.is_some() || self.profile.is_some()
    }

    /// Whether the command line asks for JSON.
    pub const fn json(&self) -> bool {
        self.json || self.output.is_some()
    }

    fn address(&self) -> Result<String> {
        files::server(self.server.as_deref(), self.profile.as_deref())
    }

    fn client(&self) -> Result<Client> {
        let server = self.address()?;
        // The file is not needed, and so not read, beside the variable.
        let token = match token_of_env() {
            Some(token) => Some(token),
            None => Credentials::load()?.token(&server),
        };
        Client::new(server, token)
    }

    /// How a command that changes something reports.
    fn form(&self) -> Form {
        if self.json() { Form::Json } else { Form::Human }
    }

    /// How a list or a single thing is shown. A program that reads the
    /// answer gets JSON without asking.
    fn form_of_read(&self) -> Form {
        if self.json() || !std::io::stdout().is_terminal() {
            Form::Json
        } else {
            Form::Human
        }
    }
}

/// A word of the API as the value of an option.
fn word<T: DeserializeOwned + Clone + Send + Sync + 'static>(
    text: &str,
) -> std::result::Result<T, String> {
    serde_json::from_value(text.into()).map_err(|_| "not a value that the API knows".to_owned())
}

fn token_id(text: &str) -> std::result::Result<ApiTokenId, String> {
    ApiTokenId::parse(text).map_err(|e| e.message)
}

fn time(text: &str) -> std::result::Result<Timestamp, String> {
    Timestamp::parse(text).map_err(|e| e.message)
}

fn port(text: &str) -> std::result::Result<u16, String> {
    parse_port(text).map_err(|_| "a port is a number from 1 to 65535".to_owned())
}

fn duration(text: &str) -> std::result::Result<Duration, String> {
    Duration::parse(text).ok_or_else(|| "a time looks like 30m, 8h or 7d".to_owned())
}

/// Where a list begins and how long it is.
#[derive(clap::Args)]
pub struct Page {
    /// The next_cursor of the page before, unchanged.
    #[arg(long)]
    cursor: Option<String>,
    /// The most entries of this page.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_LIMIT)))]
    limit: Option<u32>,
}

/// Collects the members of a query that are set.
#[derive(Default)]
struct Members(Vec<(&'static str, String)>);

impl Members {
    fn add(mut self, name: &'static str, value: Option<impl ToString>) -> Self {
        self.0.extend(value.map(|v| (name, v.to_string())));
        self
    }

    /// A value that the API writes as a word.
    fn word(mut self, name: &'static str, value: Option<impl serde::Serialize>) -> Self {
        self.0.extend(value.map(|v| (name, show::word(&v))));
        self
    }

    fn page(self, page: Page) -> Self {
        self.add("cursor", page.cursor).add("limit", page.limit)
    }
}

#[derive(clap::Subcommand)]
pub enum Command {
    /// Sign in with a browser and keep a token for this computer. [token.create]
    Login {
        /// What the token may do. Without it: read and session.
        #[arg(long = "scope", value_name = "SCOPE", value_parser = word::<Scope>)]
        scopes: Vec<Scope>,
    },
    /// Revoke the token of this computer and remove it. [token.revoke]
    Logout,
    /// Show who you are. [me.get]
    Whoami,
    /// See what you can start from.
    #[command(subcommand)]
    Preset(ListPresets),
    /// See the session types that you can start.
    #[command(subcommand)]
    SessionType(ListSessionTypes),
    /// See the resource profiles.
    #[command(subcommand)]
    Profile(ListProfiles),
    /// Work with sessions.
    #[command(subcommand)]
    Session(Session),
    /// See the ports of a session and share them.
    #[command(subcommand)]
    Port(Port),
    /// Carry the bytes of an SSH client to a session. The lines for your SSH
    /// configuration on the page of the session run this. [ssh.connect]
    Ssh {
        /// The id of the session.
        id: SessionId,
    },
    /// Work with API tokens.
    #[command(subcommand)]
    Token(Token),
    /// Work with your sign-ins.
    #[command(subcommand)]
    Auth(SignIns),
    /// Read the audit log.
    #[command(subcommand)]
    Audit(Audit),
    /// Read the launch policy.
    #[command(subcommand)]
    Policy(Policy),
    /// Read what an error code means.
    #[command(subcommand)]
    Error(Explain),
    /// Read the description of the API.
    #[command(subcommand)]
    Api(Describe),
    /// See the state of the installation.
    #[command(subcommand)]
    Admin(Admin),
}

#[derive(clap::Subcommand)]
pub enum ListPresets {
    /// List the presets. [preset.list]
    List,
}

#[derive(clap::Subcommand)]
pub enum ListSessionTypes {
    /// List the session types. [session_type.list]
    List,
}

#[derive(clap::Subcommand)]
pub enum ListProfiles {
    /// List the resource profiles. [resource_profile.list]
    List,
}

#[derive(clap::Subcommand)]
pub enum ListBackends {
    /// List the backends. [backend.list]
    List,
}

#[derive(clap::Subcommand)]
pub enum Session {
    /// List sessions. [session.list]
    List {
        /// Only the sessions of this user.
        #[arg(long, value_parser = UserId::parse)]
        owner: Option<UserId>,
        /// Only sessions in this state. Can be given more than once.
        #[arg(long = "state", value_name = "STATE", value_parser = word::<SessionState>)]
        states: Vec<SessionState>,
        /// Only sessions on this backend.
        #[arg(long)]
        backend: Option<String>,
        /// Only sessions of this type.
        #[arg(long)]
        session_type: Option<String>,
        #[command(flatten)]
        page: Page,
    },
    /// Show one session. [session.get]
    Get {
        /// The id of the session.
        #[arg(value_parser = SessionId::parse)]
        id: SessionId,
    },
    /// Start a session. [session.start]
    Start {
        /// The preset to start from.
        #[arg(long)]
        preset: String,
        /// The session type. Without it the preset chooses.
        #[arg(long)]
        session_type: Option<String>,
        /// The resource profile. Without it the preset chooses.
        #[arg(long)]
        resource_profile: Option<String>,
        /// The backend. Without it your default is taken.
        #[arg(long)]
        backend: Option<String>,
    },
    /// Start a stopped session again. [session.resume]
    Resume {
        /// The id of the session.
        #[arg(value_parser = SessionId::parse)]
        id: SessionId,
    },
    /// Stop a session. It can be resumed. [session.stop]
    Stop {
        /// The id of the session.
        #[arg(value_parser = SessionId::parse)]
        id: SessionId,
    },
    /// Keep a session running that is about to be stopped for idleness.
    /// [session.keep_alive]
    KeepAlive {
        /// The id of the session.
        #[arg(value_parser = SessionId::parse)]
        id: SessionId,
    },
    /// Delete a session. The home stays. [session.delete]
    Delete {
        /// The id of the session.
        #[arg(value_parser = SessionId::parse)]
        id: SessionId,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
    /// Delete a session whose backend does not answer. [session.force_delete]
    ForceDelete {
        /// The id of the session.
        #[arg(value_parser = SessionId::parse)]
        id: SessionId,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
    /// Cut the agent of a session off. [session.agent_revoke]
    RevokeAgent {
        /// The id of the session.
        #[arg(value_parser = SessionId::parse)]
        id: SessionId,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
    /// Print the address that opens a session in a browser. [session.open]
    Open {
        /// The id of the session.
        #[arg(value_parser = SessionId::parse)]
        id: SessionId,
    },
    /// Print a log of a session. [session.logs]
    Logs {
        /// The id of the session.
        #[arg(value_parser = SessionId::parse)]
        id: SessionId,
        /// startup, agent or runtime. Without it the state of the session decides.
        #[arg(long, value_parser = word::<LogSource>)]
        source: Option<LogSource>,
        /// How many of the last lines.
        #[arg(long)]
        tail: Option<u32>,
        /// Only lines at or after this time.
        #[arg(long, value_parser = time)]
        since: Option<Timestamp>,
        /// The incarnation of the session, from 1.
        #[arg(long)]
        generation: Option<u32>,
        /// Print new lines as they come.
        #[arg(long)]
        follow: bool,
    },
}

#[derive(clap::Subcommand)]
pub enum Port {
    /// List what listens in a session, and who gets in. [port.list]
    List {
        /// The id of the session.
        #[arg(value_parser = SessionId::parse)]
        session: SessionId,
    },
    /// Let others open a port of a session. They reach the program itself,
    /// and whatever else listens on the port later. [port.share]
    Share {
        /// The id of the session.
        #[arg(value_parser = SessionId::parse)]
        session: SessionId,
        /// The port.
        #[arg(value_parser = port)]
        port: u16,
        /// named, signed_in or public_link. Without it: named.
        #[arg(long, value_parser = word::<Audience>, default_value = "named")]
        audience: Audience,
        /// Who gets in: user:<name>, group:<name>, or the name of a user.
        /// Can be given more than once.
        #[arg(long = "with", value_name = "WHO")]
        with: Vec<String>,
        /// How long the share lasts, such as 8h.
        #[arg(long, value_parser = duration)]
        expires_in: Option<Duration>,
    },
    /// End a share. Who is connected by it is cut off. [port.unshare]
    Unshare {
        /// The id of the share, from the list.
        #[arg(value_parser = PortGrantId::parse)]
        id: PortGrantId,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(clap::Subcommand)]
pub enum Token {
    /// List API tokens. A browser sign-in is needed. [token.list]
    List {
        /// The tokens of this user.
        #[arg(long, value_parser = UserId::parse)]
        owner: Option<UserId>,
        #[command(flatten)]
        page: Page,
    },
    /// Revoke an API token. [token.revoke]
    Revoke {
        /// The 8 characters that name the token. Write -- before an id that begins with a hyphen.
        #[arg(value_parser = token_id)]
        id: ApiTokenId,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(clap::Subcommand)]
pub enum SignIns {
    /// List your sign-ins. A browser sign-in is needed. [sign_in_session.list]
    Sessions,
    /// End one of your sign-ins. [sign_in_session.end]
    EndSession {
        /// The id of the sign-in.
        #[arg(value_parser = SignInSessionId::parse)]
        id: SignInSessionId,
    },
}

/// The part of the command `backup` that reads.
#[derive(clap::Subcommand)]
pub enum Backup {
    /// Show the last backup and whether it is still whole. [backup.status]
    Status,
}

/// The part of the command `user` that reads. The other part belongs to the
/// server host.
#[derive(clap::Subcommand)]
pub enum User {
    /// List users. [user.list]
    List {
        /// Only the user of exactly this name.
        #[arg(long)]
        name: Option<String>,
        /// Only disabled users, or only the others.
        #[arg(long)]
        disabled: Option<bool>,
        #[command(flatten)]
        page: Page,
    },
    /// Show one user. [user.get]
    Get {
        /// The id of the user.
        #[arg(value_parser = UserId::parse)]
        id: UserId,
    },
}

#[derive(clap::Args)]
pub struct AuditFilter {
    /// Only events of this kind. Can be given more than once.
    #[arg(long = "kind", value_name = "KIND", value_parser = word::<AuditKind>)]
    kinds: Vec<AuditKind>,
    /// Only what this user did.
    #[arg(long, value_parser = UserId::parse)]
    actor: Option<UserId>,
    /// Only events about this kind of thing.
    #[arg(long, value_parser = word::<SubjectKind>)]
    subject_kind: Option<SubjectKind>,
    /// Only events about the thing of this id.
    #[arg(long)]
    subject: Option<String>,
    /// success, denied or failed.
    #[arg(long, value_parser = word::<Outcome>)]
    outcome: Option<Outcome>,
    /// Only events with this reason.
    #[arg(long)]
    reason: Option<String>,
    /// Only events at or after this time.
    #[arg(long, value_parser = time)]
    since: Option<Timestamp>,
    /// Only events before this time.
    #[arg(long, value_parser = time)]
    until: Option<Timestamp>,
    /// Only events from this number on.
    #[arg(long)]
    seq_from: Option<i64>,
    /// Only events up to this number.
    #[arg(long)]
    seq_to: Option<i64>,
}

impl AuditFilter {
    fn members(self) -> Members {
        let mut members = Members::default();
        for kind in self.kinds {
            members = members.word("kind", Some(kind));
        }
        members
            .add("actor", self.actor)
            .word("subject_kind", self.subject_kind)
            .add("subject", self.subject)
            .word("outcome", self.outcome)
            .add("reason", self.reason)
            .add("since", self.since)
            .add("until", self.until)
            .add("seq_from", self.seq_from)
            .add("seq_to", self.seq_to)
    }
}

#[derive(clap::Subcommand)]
pub enum Audit {
    /// List events. [audit.list]
    List {
        #[command(flatten)]
        filter: AuditFilter,
        /// The newest first (desc) or last (asc).
        #[arg(long, value_parser = ["desc", "asc"])]
        order: Option<String>,
        #[command(flatten)]
        page: Page,
    },
    /// Show one event. [audit.get]
    Get {
        /// The id of the event.
        #[arg(value_parser = AuditEventId::parse)]
        id: AuditEventId,
    },
    /// Print events as JSON lines. [audit.export]
    Export {
        #[command(flatten)]
        filter: AuditFilter,
    },
}

#[derive(clap::Subcommand)]
pub enum Policy {
    /// Show the rules that stand. [policy.get]
    Get,
    /// Say what the policy would decide about a start, and start nothing.
    /// [policy.explain]
    Explain {
        /// The sign-in name of the person who would start it.
        #[arg(long)]
        user: String,
        /// The preset to start from.
        #[arg(long)]
        preset: String,
        /// The session type. Without it the preset chooses.
        #[arg(long)]
        session_type: Option<String>,
        /// The resource profile. Without it the preset chooses.
        #[arg(long)]
        resource_profile: Option<String>,
        /// The backend. Without it the default of the person is taken.
        #[arg(long)]
        backend: Option<String>,
    },
}

#[derive(clap::Subcommand)]
pub enum Explain {
    /// Explain a code. It needs no server. [error.get]
    Explain {
        /// The code, such as session.limit_reached.
        code: String,
    },
}

#[derive(clap::Subcommand)]
pub enum Describe {
    /// Print the OpenAPI description. [api.description.get]
    Openapi,
}

#[derive(clap::Subcommand)]
pub enum Admin {
    /// See a session type on every backend.
    #[command(subcommand)]
    SessionType(SessionTypeStatus),
    /// See the backends.
    #[command(subcommand)]
    Backend(BackendStatus),
    /// See the store.
    #[command(subcommand)]
    Store(StoreStatus),
    /// See what has to be in a mirror.
    #[command(subcommand)]
    Offline(OfflineStatus),
    /// See objects that no session names.
    #[command(subcommand)]
    Orphan(OrphanStatus),
    /// See the export of metrics, traces and the log.
    #[command(subcommand)]
    Telemetry(TelemetryStatus),
}

#[derive(clap::Subcommand)]
pub enum TelemetryStatus {
    /// Show whether a collector is set and takes what is sent. [telemetry.status]
    Status,
}

#[derive(clap::Subcommand)]
pub enum SessionTypeStatus {
    /// Show where a session type can run and what protects it. [session_type.status]
    Status {
        /// The name of the session type.
        name: String,
    },
}

#[derive(clap::Subcommand)]
pub enum BackendStatus {
    /// List the backends with their protections. [backend.status]
    List,
}

#[derive(clap::Subcommand)]
pub enum StoreStatus {
    /// Show the store. [store.status]
    Status,
}

#[derive(clap::Subcommand)]
pub enum OfflineStatus {
    /// List what has to be in a mirror, with its digest. [offline.status]
    Status,
}

#[derive(clap::Subcommand)]
pub enum OrphanStatus {
    /// List the objects. [orphan.list]
    List,
}

/// Runs a command.
pub async fn run(command: Command, options: &Options) -> Result<()> {
    match command {
        Command::Login { scopes } => {
            let client = Client::new(options.address()?, None)?;
            login::login(&client, &scopes, options.form()).await
        }
        Command::Logout => login::logout(options.address()?, options.form()).await,
        Command::Whoami => read(options, "me.get", &[], Members::default(), show::me).await,
        Command::Preset(ListPresets::List) => list(options, "preset.list", show::presets).await,
        Command::SessionType(ListSessionTypes::List) => {
            list(options, "session_type.list", show::session_types).await
        }
        Command::Profile(ListProfiles::List) => {
            list(options, "resource_profile.list", show::profiles).await
        }
        Command::Session(command) => session(command, options).await,
        Command::Port(command) => ports(command, options).await,
        Command::Token(Token::List { owner, page }) => {
            let members = Members::default().add("owner", owner).page(page);
            read(options, "token.list", &[], members, show::tokens).await
        }
        Command::Token(Token::Revoke { id, yes }) => {
            confirm(&format!("Revoke the API token {id}"), &[id.as_str()], yes)?;
            act(options, "token.revoke", id.as_str(), "The token is revoked").await
        }
        Command::Auth(SignIns::Sessions) => {
            list(options, "sign_in_session.list", show::sign_ins).await
        }
        Command::Auth(SignIns::EndSession { id }) => {
            let done = "The sign-in is ended";
            act(options, "sign_in_session.end", &id.to_string(), done).await
        }
        Command::Audit(command) => audit(command, options).await,
        Command::Policy(command) => policy(command, options).await,
        Command::Ssh { .. } if options.json() => Err(Failure::usage(
            "ssh passes bytes on and has no answer to show as JSON",
        )),
        Command::Ssh { id } => ssh::ssh(&options.client()?, id).await,
        Command::Error(Explain::Explain { code }) => explain(&code, options),
        Command::Api(Describe::Openapi) => {
            let request = Request::new("api.description.get", &[])?;
            say(&options.client()?.ask(request).await?);
            Ok(())
        }
        Command::Admin(command) => admin(command, options).await,
    }
}

/// Runs the part of the command `backend` that reads.
pub async fn backend(command: ListBackends, options: &Options) -> Result<()> {
    let ListBackends::List = command;
    list(options, "backend.list", show::backends).await
}

/// Runs the part of the command `user` that reads.
pub async fn backup(command: Backup, options: &Options) -> Result<()> {
    let Backup::Status = command;
    list(options, "backup.status", show::backup_status).await
}

pub async fn user(command: User, options: &Options) -> Result<()> {
    match command {
        User::List {
            name,
            disabled,
            page,
        } => {
            let members = Members::default()
                .add("name", name)
                .add("disabled", disabled)
                .page(page);
            read(options, "user.list", &[], members, show::users).await
        }
        User::Get { id } => {
            let id = id.to_string();
            read(options, "user.get", &[&id], Members::default(), show::user).await
        }
    }
}

/// Asks for something and shows it: as the API wrote it, or as a rendering.
async fn read<T: DeserializeOwned>(
    options: &Options,
    operation: &str,
    values: &[&str],
    members: Members,
    human: fn(&T) -> String,
) -> Result<()> {
    let client = options.client()?;
    let request = Request::new(operation, values)?.query(&members.0);
    let body = client.ask(request).await?;
    print(&client, &body, options.form_of_read(), human)
}

fn print<T: DeserializeOwned>(
    client: &Client,
    body: &str,
    form: Form,
    human: fn(&T) -> String,
) -> Result<()> {
    match form {
        Form::Json => say(body.trim_end()),
        Form::Human => say(&human(&client.parse(body)?)),
    }
    Ok(())
}

async fn list<T: DeserializeOwned>(
    options: &Options,
    operation: &str,
    human: fn(&T) -> String,
) -> Result<()> {
    read(options, operation, &[], Members::default(), human).await
}

/// Asks for a change whose answer has no body.
async fn act(options: &Options, operation: &str, id: &str, done: &str) -> Result<()> {
    let client = options.client()?;
    let body = client.ask(Request::new(operation, &[id])?).await?;
    match options.form() {
        Form::Json if !body.is_empty() => say(body.trim_end()),
        // The API answers 204, so there is no JSON to print.
        Form::Json => {}
        Form::Human => say(&format!("{done}.")),
    }
    Ok(())
}

async fn session(command: Session, options: &Options) -> Result<()> {
    match command {
        Session::List {
            owner,
            states,
            backend,
            session_type,
            page,
        } => {
            let mut members = Members::default().add("owner", owner);
            for state in states {
                members = members.add("state", Some(state));
            }
            let members = members
                .add("backend", backend)
                .add("session_type", session_type)
                .page(page);
            read(options, "session.list", &[], members, show::sessions).await
        }
        Session::Get { id } => {
            let (id, none) = (id.to_string(), Members::default());
            read(options, "session.get", &[&id], none, show::session).await
        }
        Session::Start {
            preset,
            session_type,
            resource_profile,
            backend,
        } => {
            let start = StartSession {
                session_type,
                environment: Environment::Preset { name: preset },
                resource_profile,
                backend,
                home: None,
            };
            let body = serde_json::to_value(start)
                .map_err(|_| Failure::usage("the request could not be written"))?;
            let client = options.client()?;
            let request = Request::new("session.start", &[])?.body(body);
            let answer = client.ask(request).await?;
            print(&client, &answer, options.form(), show::session)
        }
        Session::Resume { id } => change(options, "session.resume", id).await,
        Session::Stop { id } => change(options, "session.stop", id).await,
        Session::KeepAlive { id } => change(options, "session.keep_alive", id).await,
        Session::Delete { id, yes } => {
            name_session(options, "Delete the session", id, yes).await?;
            let done = "The session is being deleted. The home stays";
            act(options, "session.delete", &id.to_string(), done).await
        }
        Session::ForceDelete { id, yes } => {
            let what = "Delete the session without its backend, which may leave processes running,";
            name_session(options, what, id, yes).await?;
            let client = options.client()?;
            let request = Request::new("session.force_delete", &[&id.to_string()])?;
            let answer = client.ask(request).await?;
            print(&client, &answer, options.form(), show::force_deleted)
        }
        Session::RevokeAgent { id, yes } => {
            name_session(options, "Cut off the agent of the session", id, yes).await?;
            let done = "The credentials of the agent are revoked";
            act(options, "session.agent_revoke", &id.to_string(), done).await
        }
        Session::Open { id } => {
            let client = options.client()?;
            let request = Request::new("session.open", &[&id.to_string()])?;
            let answer = client.ask(request).await?;
            print(&client, &answer, options.form(), show::opened)
        }
        Session::Logs {
            id,
            source,
            tail,
            since,
            generation,
            follow,
        } => {
            let members = Members::default()
                .word("source", source)
                .add("tail", tail)
                .add("since", since)
                .add("generation", generation)
                .add("follow", follow.then_some(true));
            let id = id.to_string();
            if follow {
                let request = Request::new("session.logs", &[&id])?.query(&members.0);
                return stream(&options.client()?, request).await;
            }
            read(options, "session.logs", &[&id], members, show::log).await
        }
    }
}

async fn ports(command: Port, options: &Options) -> Result<()> {
    match command {
        Port::List { session } => {
            let (id, none) = (session.to_string(), Members::default());
            read(options, "port.list", &[&id], none, show::ports).await
        }
        Port::Share {
            session,
            port,
            audience,
            with,
            expires_in,
        } => {
            let share = SharePort {
                audience,
                principals: with,
                expires_in,
                expires_at: None,
            };
            let body = serde_json::to_value(share)
                .map_err(|_| Failure::usage("the request could not be written"))?;
            let client = options.client()?;
            let values = [&*session.to_string(), &*port.to_string()];
            let request = Request::new("port.share", &values)?.body(body);
            let answer = client.ask(request).await?;
            print(&client, &answer, options.form(), show::shared)
        }
        Port::Unshare { id, yes } => {
            let id = id.to_string();
            confirm(&format!("End the share {id}"), &[&id], yes)?;
            act(options, "port.unshare", &id, "The share is over").await
        }
    }
}

/// Asks for a change of a session and shows the session.
async fn change(options: &Options, operation: &str, id: SessionId) -> Result<()> {
    let client = options.client()?;
    let request = Request::new(operation, &[&id.to_string()])?;
    let answer = client.ask(request).await?;
    print(&client, &answer, options.form(), show::session)
}

/// Names a session before something destructive happens to it. The handle is
/// asked for only where a person reads it.
async fn name_session(options: &Options, what: &str, id: SessionId, yes: bool) -> Result<()> {
    let id = id.to_string();
    if yes {
        return confirm(&format!("{what} {id}"), &[&id], yes);
    }
    can_ask()?;
    let client = options.client()?;
    let body = client.ask(Request::new("session.get", &[&id])?).await?;
    let session: SessionView = client.parse(&body)?;
    let handle = session.handle.as_str();
    confirm(&format!("{what} {handle} ({id})"), &[handle, &id], yes)
}

/// Prints lines as they come. A stream that is cut is no whole answer, and
/// the command says so.
async fn stream(client: &Client, request: Request) -> Result<()> {
    let mut response = client.open(request).await?;
    let mut out = std::io::stdout();
    loop {
        match response.chunk().await {
            Ok(None) => return Ok(()),
            Ok(Some(bytes)) => {
                if out.write_all(&bytes).and_then(|()| out.flush()).is_err() {
                    // The reader went away.
                    return Ok(());
                }
            }
            Err(_) => {
                return Err(client
                    .strange("the stream was cut before its end, so what is printed is not all"));
            }
        }
    }
}

async fn audit(command: Audit, options: &Options) -> Result<()> {
    match command {
        Audit::List {
            filter,
            order,
            page,
        } => {
            let members = filter.members().add("order", order).page(page);
            read(options, "audit.list", &[], members, show::events).await
        }
        Audit::Get { id } => {
            let client = options.client()?;
            let request = Request::new("audit.get", &[&id.to_string()])?;
            let body = client.ask(request).await?;
            let form = options.form_of_read();
            print(&client, &body, form, show::event)?;
            // A program has the digest and can ask for the other one.
            let event: AuditEvent = match form {
                Form::Json => return Ok(()),
                Form::Human => client.parse(&body)?,
            };
            if let Some(recorded) = event.policy_digest() {
                let loaded = client.ask(Request::new("policy.get", &[])?).await?;
                let loaded: PolicyView = client.parse(&loaded)?;
                let loaded = loaded.policy.map(|policy| policy.policy_digest);
                say(decided_under(recorded, loaded.as_deref()));
            }
            Ok(())
        }
        Audit::Export { filter } => {
            let request = Request::new("audit.export", &[])?.query(&filter.members().0);
            stream(&options.client()?, request).await
        }
    }
}

async fn policy(command: Policy, options: &Options) -> Result<()> {
    match command {
        Policy::Get => {
            let none = Members::default();
            read(options, "policy.get", &[], none, show::policy).await
        }
        Policy::Explain {
            user,
            preset,
            session_type,
            resource_profile,
            backend,
        } => {
            let question = ExplainPolicy {
                user,
                session_type,
                environment: Environment::Preset { name: preset },
                resource_profile,
                backend,
            };
            let body = serde_json::to_value(question)
                .map_err(|_| Failure::usage("the request could not be written"))?;
            let client = options.client()?;
            let request = Request::new("policy.explain", &[])?.body(body);
            let answer = client.ask(request).await?;
            print(&client, &answer, options.form_of_read(), show::decision)
        }
    }
}

/// Answers from the catalogue in this program.
fn explain(code: &str, options: &Options) -> Result<()> {
    let known: ErrorCode = code.parse().map_err(|_| {
        Error::new(
            ErrorCode::RequestInvalid,
            "There is no error of this code. A code looks like session.limit_reached.",
        )
    })?;
    let entry = known.entry();
    match options.form_of_read() {
        Form::Json => say_json(&entry)?,
        Form::Human => say(&show::entry(&entry)),
    }
    Ok(())
}

async fn admin(command: Admin, options: &Options) -> Result<()> {
    match command {
        Admin::SessionType(SessionTypeStatus::Status { name }) => {
            let none = Members::default();
            let human = show::session_type_status;
            read(options, "session_type.status", &[&name], none, human).await
        }
        Admin::Backend(BackendStatus::List) => {
            list(options, "backend.status", show::backend_status).await
        }
        Admin::Store(StoreStatus::Status) => {
            list(options, "store.status", show::store_status).await
        }
        Admin::Offline(OfflineStatus::Status) => {
            list(options, "offline.status", show::offline).await
        }
        Admin::Telemetry(TelemetryStatus::Status) => {
            list(options, "telemetry.status", show::telemetry_status).await
        }
        Admin::Orphan(OrphanStatus::List) => list(options, "orphan.list", show::orphans).await,
    }
}
