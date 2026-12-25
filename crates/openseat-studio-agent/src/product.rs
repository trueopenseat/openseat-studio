//! The product: its files, its start, its readiness and its end.

use crate::files::{self, OwnSocket};
use crate::http::{self, Injection};
use crate::processes::{Exit, end_all, first_to_go, signal_of};
use crate::session::{Accepted, Agent, Phase};
use crate::sockets::Tables;
use openseat_studio_types::agent::{AgentLogStream, ExitReason, MAX_DETAIL};
use openseat_studio_types::launcher::{BusyRule, Listen, Plan, ReadinessKind};
use openseat_studio_types::names::BOOTSTRAP_ENV;
use openseat_studio_types::secret::{Secret, random};
use openseat_studio_types::time::{Clock, SystemClock};
use rustix::process::Signal;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::net::unix::pipe;
use tokio::sync::oneshot;
use tokio::time::{Instant, timeout, timeout_at};

/// The longest wait for the answer to one probe.
const PROBE: Duration = Duration::from_secs(5);
/// How often in a row a probe fails before the product is not ready.
const FAILURES: u32 = 3;
/// How long the processes of a product that crashed may still answer in the
/// place of the new one. Those of code-server did for 5 s (X-05).
const OLD_LISTENER: Duration = Duration::from_secs(10);
/// How often the agent looks for the socket of a new product, and for the end
/// of an old one.
const SOCKET_POLL: Duration = Duration::from_millis(50);
/// The largest answer to a busy probe.
const MAX_BUSY: usize = 1024 * 1024;

/// The file with the credential of the session, in the runtime directory.
pub(crate) const CREDENTIAL_FILE: &str = "agent.credential";

/// Any byte stream.
pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Starts the product of a plan that was accepted, and follows it to its
/// end. It is called once.
pub(crate) async fn supervise(agent: Arc<Agent>) {
    let Some(accepted) = agent.accepted.get() else {
        return;
    };
    let plan = &accepted.plan;
    let phase = |phase| {
        agent.phase.send_replace(phase);
    };
    if let Err(error) = prepare(&agent, accepted) {
        tracing::error!("The product was not started: {error}.");
        return phase(Phase::Ended {
            code: None,
            signal: None,
            reason: None,
        });
    }
    // What cannot be served is reported as a product that never became ready.
    let never_ready = Phase::Ended {
        code: None,
        signal: None,
        reason: Some(ExitReason::ReadinessTimeout),
    };
    if let Err(error) = make_room(plan).await {
        tracing::error!("The product was not started, because it cannot listen: {error}.");
        return phase(never_ready);
    }
    let mut exit = match start(&agent, plan) {
        Ok(exit) => exit,
        Err(error) => {
            tracing::error!("The product cannot be started: {error}.");
            return phase(Phase::Ended {
                code: None,
                signal: None,
                reason: None,
            });
        }
    };
    tracing::info!("The product was started.");
    let deadline = Instant::now() + plan.readiness.timeout.std();
    let ready = tokio::select! {
        ended = &mut exit => return phase(ended_by_itself(ended)),
        ready = timeout_at(deadline, first_ready(accepted)) => ready,
    };
    let failed = match ready {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(format!("its socket cannot be used: {error}")),
        Err(_) => Some(format!("it did not answer in {}", plan.readiness.timeout)),
    };
    if let Some(why) = failed {
        if agent.ending.borrow().is_none() {
            tracing::error!("The product did not become ready: {why}. The agent ends it.");
            let signal = signal_of(&plan.stop_signal).unwrap_or(Signal::TERM);
            end_all(signal, plan.stop_grace.std(), agent.product()).await;
            return phase(never_ready);
        }
        return phase(ended_by_itself(exit.await));
    }
    tracing::info!("The product is ready.");
    agent.was_ready.send_replace(true);
    phase(Phase::Ready {
        since: SystemClock.now(),
    });
    let ended = tokio::select! {
        ended = &mut exit => ended,
        () = watch_readiness(&agent, accepted) => exit.await,
    };
    phase(ended_by_itself(ended));
}

fn ended_by_itself(exit: Result<Exit, oneshot::error::RecvError>) -> Phase {
    let exit = exit.unwrap_or(Exit {
        code: None,
        signal: None,
    });
    match (&exit.code, &exit.signal) {
        (Some(code), _) => tracing::info!("The product ended with the exit code {code}."),
        (_, Some(signal)) => tracing::info!("The product was ended by {signal}."),
        _ => tracing::info!("The product ended."),
    }
    Phase::Ended {
        code: exit.code,
        signal: exit.signal,
        reason: None,
    }
}

/// Checks the plan and writes its files and the secret of the bridge.
fn prepare(agent: &Agent, accepted: &Accepted) -> io::Result<()> {
    let plan = &accepted.plan;
    plan.check().map_err(|e| io::Error::other(e.message))?;
    if signal_of(&plan.stop_signal).is_none() {
        return Err(io::Error::other("the plan names an unknown stop signal"));
    }
    for file in &plan.files {
        let mode = u32::from_str_radix(&file.mode, 8)
            .ok()
            .filter(|m| *m <= 0o777);
        let mode = mode.ok_or_else(|| io::Error::other("a file of the plan has no usable mode"))?;
        // The first start of a product finds none of its directories.
        let made = file.path.parent().map_or(Ok(()), files::make_dirs);
        made.and_then(|()| files::write(&file.path, mode, file.content.as_bytes()))
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", file.path.display())))?;
    }
    if let Some(bridge) = &plan.bridge {
        let bytes = random::<32>().map_err(|e| io::Error::other(e.message))?;
        let secret = Secret::new(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
        files::write(&bridge.secret_file, 0o600, secret.expose().as_bytes())
            .map_err(|e| io::Error::new(e.kind(), format!("the secret of the product: {e}")))?;
        agent.output.mask(secret.expose().to_owned());
        let injection = Injection::new(bridge, secret)?;
        let _ = accepted.injection.set(injection);
    }
    Ok(())
}

/// Makes sure that nobody listens where the product will. Without it the
/// probes could be answered by what a crash has left. A listener that stays is
/// left alone, and the product must not start (SYSD-03).
async fn make_room(plan: &Plan) -> io::Result<()> {
    let deadline = Instant::now() + OLD_LISTENER.min(plan.readiness.timeout.std());
    loop {
        let room = match &plan.listen {
            Listen::Socket(path) => files::clear_stale_socket(path).await,
            Listen::Port(port) => {
                match Tables::read()?
                    .behind(Ipv4Addr::LOCALHOST.into(), *port)
                    .next()
                {
                    None => Ok(()),
                    Some(_) => Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("something listens on the port {port}"),
                    )),
                }
            }
        };
        match room {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && Instant::now() < deadline => {
                tokio::time::sleep(SOCKET_POLL).await;
            }
            room => return room,
        }
    }
}

/// Starts the command of the plan in a process group of its own.
fn start(agent: &Arc<Agent>, plan: &Plan) -> io::Result<oneshot::Receiver<Exit>> {
    let (program, args) = plan
        .command
        .split_first()
        .ok_or_else(|| io::Error::other("the plan has no command"))?;
    let (stdout, out) = pipe_to_ring()?;
    let (stderr, err) = pipe_to_ring()?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env_remove(BOOTSTRAP_ENV)
        .envs(&plan.env)
        .current_dir(&plan.cwd)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .process_group(0);
    let child = first_to_go(|| command.spawn()).map_err(|e| {
        let what = if plan.cwd.is_dir() {
            program.clone()
        } else {
            format!("the directory {}", plan.cwd.display())
        };
        io::Error::new(e.kind(), format!("{what}: {e}"))
    })?;
    agent.product.store(child.id(), Ordering::Relaxed);
    let exit = agent.children.watch(child.id());
    for (stream, output) in [(AgentLogStream::Stdout, out), (AgentLogStream::Stderr, err)] {
        let ring = agent.output.clone();
        tokio::spawn(async move { ring.capture(stream, output).await });
    }
    Ok(exit)
}

fn pipe_to_ring() -> io::Result<(Stdio, pipe::Receiver)> {
    let (sender, receiver) = pipe::pipe()?;
    Ok((sender.into_blocking_fd()?.into(), receiver))
}

/// Waits until the first probe passes. An error is a socket that can never
/// be served.
async fn first_ready(accepted: &Accepted) -> io::Result<()> {
    if let Listen::Socket(path) = &accepted.plan.listen {
        loop {
            match OwnSocket::open(path) {
                Ok(socket) => {
                    socket.make_private()?;
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    tokio::time::sleep(SOCKET_POLL).await;
                }
                Err(e) => return Err(e),
            }
        }
    }
    let mut every = tokio::time::interval(accepted.plan.readiness.interval.std());
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        if probe(accepted).await.is_ok() {
            return Ok(());
        }
    }
}

/// Goes on with the probe and tells when the product stops answering and
/// when it answers again.
async fn watch_readiness(agent: &Agent, accepted: &Accepted) {
    let interval = accepted.plan.readiness.interval.std();
    let mut failures = 0;
    loop {
        tokio::time::sleep(interval).await;
        match probe(accepted).await {
            Ok(()) => {
                if failures >= FAILURES {
                    tracing::info!("The product answers again.");
                    agent.phase.send_replace(Phase::Ready {
                        since: SystemClock.now(),
                    });
                }
                failures = 0;
            }
            Err(why) => {
                failures = failures.saturating_add(1);
                if failures == FAILURES {
                    tracing::warn!("The product does not answer: {why}.");
                    agent.phase.send_replace(Phase::NotReady {
                        since: SystemClock.now(),
                        detail: why.chars().take(MAX_DETAIL).collect(),
                    });
                }
            }
        }
    }
}

/// Connects to the listener of the product, which has to be of this account.
pub(crate) async fn connect(listen: &Listen) -> io::Result<Box<dyn Io>> {
    Ok(match listen {
        Listen::Socket(path) => Box::new(OwnSocket::open(path)?.connect().await?),
        Listen::Port(port) => {
            let io = TcpStream::connect((Ipv4Addr::LOCALHOST, *port)).await?;
            let uid = rustix::process::geteuid().as_raw();
            let tables = Tables::read()?;
            let mut behind = tables.behind(Ipv4Addr::LOCALHOST.into(), *port);
            if !behind.all(|l| l.uid == uid) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "another account listens on the port",
                ));
            }
            Box::new(io)
        }
    })
}

/// Asks the product once whether it is ready.
async fn probe(accepted: &Accepted) -> Result<(), String> {
    let readiness = &accepted.plan.readiness;
    let ask = async {
        let ReadinessKind::Http = readiness.kind;
        let io = connect(&readiness.target).await?;
        http::get(
            io,
            &accepted.plan.session_host,
            &readiness.path,
            accepted.injection.get(),
            0,
        )
        .await
    };
    match timeout(PROBE, ask).await {
        Ok(Ok((200..=399, _))) => Ok(()),
        Ok(Ok((status, _))) => Err(format!("the probe was answered with the status {status}")),
        Ok(Err(error)) => Err(format!("the probe failed: {error}")),
        Err(_) => Err(format!("the probe had no answer in {} s", PROBE.as_secs())),
    }
}

/// Asks the product whether it is busy. `None` where the plan has no such
/// probe or the answer cannot be read.
pub(crate) async fn busy(accepted: &Accepted) -> Option<bool> {
    let busy = accepted.plan.busy_probe.as_ref()?;
    let ask = async {
        let io = connect(&accepted.plan.listen).await?;
        let host = &accepted.plan.session_host;
        http::get(io, host, &busy.path, accepted.injection.get(), MAX_BUSY).await
    };
    let (status, body) = timeout(PROBE, ask).await.ok()?.ok()?;
    if status != 200 {
        return None;
    }
    let BusyRule::AnyKernelBusy = busy.rule;
    let kernels: Vec<serde_json::Value> = serde_json::from_slice(&body).ok()?;
    Some(kernels.iter().any(|k| k["execution_state"] == "busy"))
}

/// Removes the secrets that the agent wrote. The helper removes the
/// directory with the rest.
pub(crate) fn forget(agent: &Agent) {
    let bridge = agent.accepted.get().and_then(|a| a.plan.bridge.as_ref());
    let bridge = bridge.map(|b| b.secret_file.clone());
    let credential: PathBuf = agent.runtime_dir.join(CREDENTIAL_FILE);
    for file in bridge.into_iter().chain([credential]) {
        let _ = std::fs::remove_file(file);
    }
}
