//! The connection to the server: the dial, the exchange of the credential,
//! the control stream and the way back after a loss (AGNT-01 to AGNT-05).

use crate::activity;
use crate::backoff::Backoff;
use crate::channel::{
    ChannelStream, Inbound, Mux, Role, VERSION, WsByteStream, read_body, read_control,
    websocket_config, write_control,
};
use crate::dial::Endpoint;
use crate::pod::probe;
use crate::product::{self, CREDENTIAL_FILE};
use crate::session::{Accepted, Agent, Phase};
use crate::{files, hooks, processes, ssh, streams, terminal};
use openseat_studio_types::agent::{
    self, AgentFrame, AgentLogSource, AgentLogStream, Close, Credential, ExitReport, Hello,
    HookResult, LogReport, MAX_LOG_FRAME, MAX_STREAMS, ReadyReport, SESSION_HOOKS, Seq,
    ServerFrame, SshHostKey, StopOrder, Welcome, close,
};
use openseat_studio_types::api::PROBLEM_JSON;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::kubernetes::pod::ACCOUNT_SHELL;
use openseat_studio_types::launcher::Plan;
use openseat_studio_types::names::AGENT_SUBPROTOCOL;
use openseat_studio_types::secret::{AgentSecretKind, Secret, holds_agent_secret};
use openseat_studio_types::time::Timestamp;
use rustix::process::Signal;
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{Instant, MissedTickBehavior, timeout};
use tokio_tungstenite::client_async_with_config;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderMap, HeaderValue, header};
use tokio_tungstenite::tungstenite::{self};

/// The longest message that the agent takes. Its own limit, because it hears
/// the one of the server only after the connection stands.
const MAX_INBOUND: usize = 4 * 1024 * 1024;
/// The longest message that it sends: the smallest value that a server may
/// be set to.
const MAX_OUTBOUND: usize = 64 * 1024;
/// How long the way from the dial to `welcome` may take. In a crowd that
/// comes back at one moment a handshake waits for its turn, and an attempt
/// that is given up before that begins at the end of the queue (DL-429).
const CONNECT: Duration = Duration::from_secs(90);
/// How long a new launch token is looked for after the first refusal of the
/// old one (AGNT-02).
const TOKEN_WAIT: Duration = Duration::from_secs(5 * 60);
/// How long the end of a connection may take.
const CLOSE: Duration = Duration::from_secs(1);

/// Why a connection ended.
#[derive(Debug, PartialEq, Eq)]
enum End {
    /// It is gone. `good` says that it had carried a heartbeat both ways.
    Lost { good: bool },
    /// The server refused the agent with this code.
    Refused(ErrorCode),
}

const LOST: End = End::Lost { good: false };

/// Whether a retry can never change the answer.
const fn is_final(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::AgentLaunchTokenInvalid
            | ErrorCode::AgentWrongSession
            | ErrorCode::AgentCredentialRevoked
            | ErrorCode::AgentVersionUnsupported
    )
}

/// Connects again and again. It returns when the server refuses the agent
/// for good, and when the session ends.
pub(crate) async fn run(agent: Arc<Agent>, mut endpoint: Endpoint) {
    let mut held = stored_credential(&agent);
    let mut token = agent.bootstrap.launch_token.clone();
    let mut first_refusal: Option<Instant> = None;
    let mut backoff = Backoff::new();
    let mut finished = agent.finished.subscribe();
    loop {
        if held.is_none()
            && first_refusal.is_some()
            && let Some(new) = replaced(&agent)
        {
            (token, endpoint) = new;
        }
        let secret = held.clone().unwrap_or_else(|| token.clone());
        match connect(&agent, &endpoint, &secret, &mut held).await {
            End::Refused(ErrorCode::AgentLaunchTokenInvalid) if held.is_none() => {
                // The Studio may have replaced the token.
                let since = *first_refusal.get_or_insert_with(Instant::now);
                if since.elapsed() >= TOKEN_WAIT {
                    tracing::error!("The server refuses the launch token of this session.");
                    return;
                }
            }
            End::Refused(code) if is_final(code) => {
                tracing::error!(code = code.as_str(), "The server refuses this agent.");
                return;
            }
            End::Refused(code) => {
                tracing::info!(code = code.as_str(), "The server refused the connection.");
            }
            End::Lost { good: true } => backoff.reset(),
            End::Lost { good: false } => {}
        }
        if agent.ending.borrow().is_some() {
            return;
        }
        let wait = backoff.wait(endpoint.is_remote());
        tracing::info!("The agent connects again in {} ms.", wait.as_millis());
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            _ = finished.wait_for(|f| *f) => return,
        }
    }
}

/// The token and the address of the bootstrap file as it is now. One that
/// cannot be used changes nothing: the next attempt looks again.
fn replaced(agent: &Agent) -> Option<(Secret, Endpoint)> {
    let (new, old) = (agent.places.read().ok()?, &agent.bootstrap);
    let same = (new.session_id, new.generation, &new.handle)
        == (old.session_id, old.generation, &old.handle);
    let endpoint = same.then(|| Endpoint::of(&new).ok()).flatten()?;
    Some((new.launch_token, endpoint))
}

/// The credential that an agent of this generation left before it was
/// started again.
fn stored_credential(agent: &Agent) -> Option<Secret> {
    let mut text = String::new();
    std::fs::File::open(agent.runtime_dir.join(CREDENTIAL_FILE))
        .ok()?
        .take(256)
        .read_to_string(&mut text)
        .ok()?;
    (AgentSecretKind::of(&text) == Some(AgentSecretKind::Session)).then(|| Secret::new(text))
}

fn store_credential(agent: &Agent, credential: &Credential) {
    let path = agent.runtime_dir.join(CREDENTIAL_FILE);
    if let Err(error) = files::write(&path, 0o600, credential.secret.expose().as_bytes()) {
        // It is held in memory too. Only a restart of the agent needs the file.
        tracing::warn!(%error, "The credential of the session cannot be written.");
    }
}

/// Whether an answer is one of the Studio. A controller or a wall between
/// the agent and the server has pages of its own for the same statuses, and
/// what it refuses now it may let through a minute later.
fn is_of_studio(headers: &HeaderMap) -> bool {
    let kind = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    kind.is_some_and(|k| k.split(';').next().map(str::trim) == Some(PROBLEM_JSON))
}

/// The meaning of a refusal before the upgrade. One answer serves every
/// cause, so the status and the secret that was shown say which it is.
fn refusal(status: u16, secret: &Secret) -> End {
    let is_token = AgentSecretKind::of(secret.expose()) == Some(AgentSecretKind::Launch);
    End::Refused(match status {
        401 if is_token => ErrorCode::AgentLaunchTokenInvalid,
        401 => ErrorCode::AgentCredentialRevoked,
        403 => ErrorCode::AgentWrongSession,
        409 => ErrorCode::AgentAlreadyConnected,
        426 => ErrorCode::AgentVersionUnsupported,
        _ => {
            tracing::warn!(status, "The server answered the dial with an error.");
            return LOST;
        }
    })
}

/// One connection from its dial to its end.
async fn connect(
    agent: &Arc<Agent>,
    endpoint: &Endpoint,
    secret: &Secret,
    held: &mut Option<Secret>,
) -> End {
    let mut finished = agent.finished.subscribe();
    let opened = tokio::select! {
        opened = timeout(CONNECT, open(agent, endpoint, secret)) => opened,
        _ = finished.wait_for(|f| *f) => return LOST,
    };
    match opened {
        Ok(Ok(link)) => {
            probe::note(&agent.places, true);
            let end = link.serve(agent, held).await;
            probe::note(&agent.places, false);
            end
        }
        Ok(Err(end)) => end,
        Err(_) => {
            tracing::warn!("The server did not answer in {} s.", CONNECT.as_secs());
            LOST
        }
    }
}

/// A connection that was admitted.
struct Link {
    mux: Mux,
    inbound: Inbound,
    control: ChannelStream,
    code: crate::channel::CloseCode,
    welcome: Box<Welcome>,
}

async fn open(
    agent: &Agent,
    endpoint: &Endpoint,
    secret: &Secret,
) -> std::result::Result<Link, End> {
    let lost = |what: &str, error: &dyn std::fmt::Display| {
        tracing::warn!("{what}: {error}.");
        LOST
    };
    let io = endpoint
        .connect()
        .await
        .map_err(|e| lost("The server cannot be reached", &e))?;
    let mut request = endpoint
        .request
        .clone()
        .into_client_request()
        .map_err(|e| lost("The agent cannot dial", &e))?;
    let mut bearer = HeaderValue::try_from(format!("Bearer {}", secret.expose()))
        .map_err(|_| lost("The agent cannot dial", &"its secret is not usable"))?;
    bearer.set_sensitive(true);
    let headers = request.headers_mut();
    headers.insert(header::AUTHORIZATION, bearer);
    headers.insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(AGENT_SUBPROTOCOL),
    );
    let config = Some(websocket_config(MAX_INBOUND));
    let socket = match client_async_with_config(request, io, config).await {
        Ok((socket, _)) => WsByteStream::new(socket, MAX_OUTBOUND),
        Err(tungstenite::Error::Http(answer)) => {
            let status = answer.status().as_u16();
            if endpoint.is_remote() && !is_of_studio(answer.headers()) {
                let what = format!("the status {status}");
                return Err(lost("Something else than the Studio answered", &what));
            }
            return Err(refusal(status, secret));
        }
        Err(error) => return Err(lost("The dial failed", &error)),
    };
    let code = socket.close_code();
    let (mux, inbound) = Mux::start(socket, Role::Agent, MAX_STREAMS as usize);
    let greeted = async {
        let mut control = mux.open().await?;
        write_control(&mut control, &AgentFrame::Hello(hello(agent))).await?;
        let first: ServerFrame = read_control(&mut control).await?;
        Result::Ok((control, first))
    };
    let (control, first) = greeted
        .await
        .map_err(|e: Error| lost("The server did not greet the agent", &e.message))?;
    match first {
        ServerFrame::Welcome(welcome) if welcome.protocol_version == VERSION => Ok(Link {
            mux,
            inbound,
            control,
            code,
            welcome,
        }),
        ServerFrame::Close(frame) => Err(closed(&frame)),
        _ => {
            code.set(close::PROTOCOL);
            Err(lost(
                "The connection ends",
                &"the first answer is no welcome",
            ))
        }
    }
}

fn hello(agent: &Agent) -> Hello {
    Hello {
        protocol_versions: agent::VERSIONS.to_vec(),
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        session_id: agent.bootstrap.session_id,
        generation: agent.bootstrap.generation,
        handle: agent.bootstrap.handle.clone(),
        started_at: agent.started_at,
        has_plan: agent.accepted.get().is_some(),
        features: vec![SESSION_HOOKS.to_owned()],
    }
}

/// What the `close` frame of the server means.
fn closed(frame: &Close) -> End {
    tracing::info!(code = frame.code, "The server closed the connection.");
    [
        ErrorCode::AgentLaunchTokenInvalid,
        ErrorCode::AgentWrongSession,
        ErrorCode::AgentCredentialRevoked,
        ErrorCode::AgentVersionUnsupported,
        ErrorCode::AgentAlreadyConnected,
    ]
    .into_iter()
    .find(|c| c.as_str() == frame.code)
    .map_or(LOST, End::Refused)
}

/// Why the agent itself closes a connection: the frame and the close code.
struct Closing {
    code: String,
    reason: String,
    status: u16,
}

impl Closing {
    fn normal(reason: &str, status: u16) -> Self {
        Self {
            code: "normal".into(),
            reason: reason.into(),
            status,
        }
    }

    fn protocol(error: &Error) -> Self {
        Self {
            code: ErrorCode::AgentProtocolError.as_str().into(),
            reason: error.message.clone(),
            status: close::PROTOCOL,
        }
    }
}

/// How the reading of the control stream ended.
enum Reading {
    /// The server closed it, or the connection is gone.
    End(End),
    /// The agent closes it.
    Close(Closing),
}

impl Link {
    async fn serve(self, agent: &Arc<Agent>, held: &mut Option<Secret>) -> End {
        let Self {
            mux,
            mut inbound,
            control,
            code,
            welcome,
        } = self;
        tracing::info!("The agent is connected.");
        agent
            .shared_loopback
            .store(welcome.shared_loopback, Ordering::Relaxed);
        for ring in [&agent.lines, &agent.output] {
            ring.resize(welcome.log_ring_bytes.get());
        }
        if let Some(credential) = &welcome.credential {
            store_credential(agent, credential);
            *held = Some(credential.secret.clone());
        }
        let (reader, writer) = tokio::io::split(control);
        let (send, to_send) = mpsc::unbounded_channel();
        if welcome.ssh.is_some() {
            let _ = send.send(Out::Report(AgentFrame::SshHostKey(SshHostKey {
                seq: 0,
                public_key: agent.host_key.public.clone(),
            })));
        }
        let mut good = false;
        let mut writing = std::pin::pin!(write(agent, writer, to_send, &welcome));
        let ended = {
            let mut finished = agent.finished.subscribe();
            tokio::select! {
                end = read(agent, reader, &welcome, &send, held, &mut good) => end,
                _ = &mut writing => Reading::End(LOST),
                () = accept(agent, &mut inbound, &welcome, &send) => Reading::End(LOST),
                () = activity::report(agent, &welcome, &send) => Reading::End(LOST),
                () = activity::ports(agent, &welcome, &send) => Reading::End(LOST),
                _ = finished.wait_for(|f| *f) =>
                    Reading::Close(Closing::normal("the session ends", close::NORMAL)),
            }
        };
        let end = match ended {
            Reading::End(End::Lost { .. }) => End::Lost { good },
            Reading::End(end) => end,
            Reading::Close(closing) => {
                tracing::info!("The agent closes the connection: {}.", closing.reason);
                code.set(closing.status);
                let _ = send.send(Out::Close(Close {
                    code: closing.code,
                    reason: closing.reason,
                }));
                let _ = timeout(CLOSE, writing).await;
                End::Lost { good }
            }
        };
        // The connection closes with its last handle. Its task ends the
        // channel of new streams when it is done.
        drop(mux);
        let _ = timeout(CLOSE, async { while inbound.recv().await.is_some() {} }).await;
        end
    }
}

/// What the parts of a connection give to the one writer of its control
/// stream. A report gets its number there.
pub(crate) enum Out {
    Report(AgentFrame),
    CredentialAck,
    Close(Close),
}

/// Handles the frames of the server. Silence for too long ends it.
async fn read(
    agent: &Arc<Agent>,
    mut control: ReadHalf<ChannelStream>,
    welcome: &Welcome,
    send: &mpsc::UnboundedSender<Out>,
    held: &mut Option<Secret>,
    good: &mut bool,
) -> Reading {
    let silence = welcome.heartbeat_interval.std() * welcome.heartbeat_misses.max(1);
    loop {
        let body = match timeout(silence, read_body(&mut control)).await {
            Err(_) => {
                let closing = Closing::normal("the server is silent", close::GOING_AWAY);
                return Reading::Close(closing);
            }
            Ok(Err(error)) if error.code == ErrorCode::AgentProtocolError => {
                return Reading::Close(Closing::protocol(&error));
            }
            Ok(Err(_)) => return Reading::End(LOST),
            Ok(Ok(body)) => body,
        };
        let frame = match agent::decode::<ServerFrame>(VERSION, &body) {
            Ok(Some(frame)) => frame,
            Ok(None) => continue,
            Err(error) => return Reading::Close(Closing::protocol(&error)),
        };
        match frame {
            ServerFrame::HeartbeatAck(_) => *good = true,
            ServerFrame::Plan(plan) => {
                if let Err(error) = take_on(agent, *plan) {
                    return Reading::Close(Closing::protocol(&error));
                }
            }
            ServerFrame::Stop(order) => stop(agent, &order),
            ServerFrame::HookRun(run) => hooks::order(agent, *run, send),
            ServerFrame::RotateCredential(rotation) => {
                store_credential(agent, &rotation.credential);
                *held = Some(rotation.credential.secret.clone());
                let _ = send.send(Out::CredentialAck);
            }
            ServerFrame::Close(frame) => return Reading::End(closed(&frame)),
            ServerFrame::Welcome(_) => {
                let error = agent::protocol_error("a second welcome");
                return Reading::Close(Closing::protocol(&error));
            }
        }
    }
}

/// Puts the shell of the person where the plan has the sign for it.
fn name_shell(command: &mut [String], env: &mut BTreeMap<String, String>, shell: &str) {
    for text in command.iter_mut().chain(env.values_mut()) {
        *text = text.replace(ACCOUNT_SHELL, shell);
    }
}

/// Starts the product of the first plan. A later one is not followed, so
/// that a product is never started twice.
fn take_on(agent: &Arc<Agent>, mut plan: Plan) -> Result<()> {
    if agent.accepted.get().is_some() || agent.ending.borrow().is_some() {
        tracing::warn!("A further plan was ignored.");
        return Ok(());
    }
    let texts = plan.command.iter().chain(plan.env.values());
    let mut texts = texts.chain(plan.files.iter().map(|f| &f.content));
    if texts.any(|t| holds_agent_secret(t)) {
        return Err(agent::protocol_error("the plan holds an agent secret"));
    }
    let shell = terminal::login_shell();
    name_shell(&mut plan.command, &mut plan.env, &shell.to_string_lossy());
    let accepted = Accepted {
        plan,
        injection: OnceLock::new(),
    };
    agent.hooks.expect(&accepted.plan.start_hooks);
    if agent.accepted.set(accepted).is_ok() {
        tokio::spawn(product::supervise(Arc::clone(agent)));
    }
    Ok(())
}

fn stop(agent: &Agent, order: &StopOrder) {
    tracing::info!("The server ends the session.");
    let signal = processes::signal_of(&order.signal).unwrap_or_else(|| {
        tracing::warn!("The signal of the order is unknown; SIGTERM is sent.");
        Signal::TERM
    });
    if agent.ending.borrow().is_none() {
        agent.hooks.expect_stop(order.stop_hooks);
    }
    agent.end(signal, order.grace.std());
}

/// Takes the streams that the server opens.
async fn accept(
    agent: &Arc<Agent>,
    inbound: &mut Inbound,
    welcome: &Welcome,
    send: &mpsc::UnboundedSender<Out>,
) {
    let limit = usize::try_from(welcome.limits.max_streams).unwrap_or(usize::MAX);
    let terms = Arc::new(streams::Terms {
        places: Semaphore::new(limit.min(Semaphore::MAX_PERMITS)),
        ssh: welcome.ssh.clone().map(|rules| ssh::Offer {
            rules: Arc::new(rules),
            shared_loopback: welcome.shared_loopback,
            reports: send.clone(),
        }),
    });
    while let Some(stream) = inbound.recv().await {
        tokio::spawn(streams::serve(
            Arc::clone(agent),
            stream,
            Arc::clone(&terms),
        ));
    }
}

/// The one writer of the control stream: heartbeats, the reports of the
/// other parts, the state of the product and the lines of the start.
async fn write(
    agent: &Agent,
    mut control: WriteHalf<ChannelStream>,
    mut to_send: mpsc::UnboundedReceiver<Out>,
    welcome: &Welcome,
) -> Result<()> {
    let mut phase = agent.phase.subscribe();
    let mut grown = agent.lines.follow();
    let mut line = 0;
    let mut told: Option<Phase> = None;
    let mut beat = tokio::time::interval(welcome.heartbeat_interval.std());
    beat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut closing = None;
    loop {
        // The state goes first on a new connection, and the lines that
        // explain it go before it.
        let now = phase.borrow_and_update().clone();
        grown.borrow_and_update();
        if !*agent.was_ready.borrow() && !matches!(told, Some(Phase::Ended { .. })) {
            loop {
                let (lines, next) = agent.lines.read(line, MAX_LOG_FRAME / 2);
                if lines.is_empty() {
                    break;
                }
                line = next;
                let report = LogReport {
                    seq: 0,
                    source: AgentLogSource::Agent,
                    stream: AgentLogStream::Log,
                    lines: lines.into_iter().map(|l| l.text).collect(),
                };
                send(agent, &mut control, AgentFrame::Log(report)).await?;
            }
        }
        if told.as_ref() != Some(&now) {
            if let Some(frame) = report_of(&now) {
                send(agent, &mut control, frame).await?;
            }
            told = Some(now);
        }
        if let Some(frame) = closing {
            return write_control(&mut control, &AgentFrame::Close(frame)).await;
        }
        tokio::select! {
            _ = beat.tick() => {
                send(agent, &mut control, AgentFrame::Heartbeat(Seq { seq: 0 })).await?;
            }
            out = to_send.recv() => match out {
                Some(Out::Report(frame)) => send(agent, &mut control, frame).await?,
                Some(Out::CredentialAck) => {
                    write_control(&mut control, &AgentFrame::CredentialAck {}).await?;
                }
                // What changed until now is told before the end.
                Some(Out::Close(frame)) => closing = Some(frame),
                None => return Ok(()),
            },
            _ = phase.changed() => {}
            _ = grown.changed(), if !*agent.was_ready.borrow() => {}
        }
    }
}

/// The frame that tells a state. A product that was not ready yet has none.
fn report_of(phase: &Phase) -> Option<AgentFrame> {
    let ready = |since: Timestamp, detail: &str| ReadyReport {
        seq: 0,
        since,
        detail: detail.into(),
    };
    Some(match phase {
        Phase::Starting => return None,
        Phase::Ready { since } => AgentFrame::Ready(ready(*since, "")),
        Phase::NotReady { since, detail } => AgentFrame::NotReady(ready(*since, detail)),
        Phase::Ended {
            code,
            signal,
            reason,
        } => AgentFrame::Exit(ExitReport {
            seq: 0,
            code: *code,
            signal: signal.clone(),
            reason: *reason,
        }),
    })
}

/// Gives a report the next number and sends it.
async fn send(
    agent: &Agent,
    control: &mut WriteHalf<ChannelStream>,
    mut frame: AgentFrame,
) -> Result<()> {
    let next = agent.seq.fetch_add(1, Ordering::Relaxed) + 1;
    match &mut frame {
        AgentFrame::Ready(ReadyReport { seq, .. })
        | AgentFrame::NotReady(ReadyReport { seq, .. })
        | AgentFrame::Log(LogReport { seq, .. })
        | AgentFrame::Exit(ExitReport { seq, .. })
        | AgentFrame::HookResult(HookResult { seq, .. })
        | AgentFrame::Heartbeat(Seq { seq }) => *seq = next,
        AgentFrame::Activity(report) => report.seq = next,
        AgentFrame::Ports(report) => report.seq = next,
        AgentFrame::SshHostKey(report) => report.seq = next,
        AgentFrame::SshEvent(report) => report.seq = next,
        AgentFrame::Hello(_) | AgentFrame::CredentialAck {} | AgentFrame::Close(_) => {}
    }
    write_control(control, &frame).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// KUBE-03: the program gets the shell of the account in the pod, and no
    /// other text of the plan changes.
    #[test]
    fn the_shell_of_the_account_takes_its_place_in_the_plan() {
        let texts = |shell: &str| {
            let command = ["tmux", "/bin/sh", shell, "-l"].map(str::to_owned);
            let env = [("SUDO_ASKPASS", "/x"), ("SHELL", shell)];
            let env = env.map(|(k, v)| (k.to_owned(), v.to_owned()));
            (command.to_vec(), BTreeMap::from(env))
        };
        for shell in ["/bin/bash", "/bin/sh"] {
            let (mut command, mut env) = texts(ACCOUNT_SHELL);
            name_shell(&mut command, &mut env, shell);
            assert_eq!((command, env), texts(shell));
        }
    }

    #[test]
    fn a_refusal_is_read_by_its_status_and_the_secret() {
        let token = AgentSecretKind::Launch.random().unwrap();
        let credential = AgentSecretKind::Session.random().unwrap();
        let code = |status, secret: &Secret| match refusal(status, secret) {
            End::Refused(code) => Some((code.as_str(), is_final(code))),
            End::Lost { .. } => None,
        };
        assert_eq!(
            code(401, &token),
            Some(("agent.launch_token_invalid", true))
        );
        assert_eq!(
            code(401, &credential),
            Some(("agent.credential_revoked", true))
        );
        assert_eq!(code(403, &credential), Some(("agent.wrong_session", true)));
        assert_eq!(
            code(409, &credential),
            Some(("agent.already_connected", false))
        );
        assert_eq!(
            code(426, &credential),
            Some(("agent.version_unsupported", true))
        );
        assert_eq!(code(503, &credential), None);
    }
}
