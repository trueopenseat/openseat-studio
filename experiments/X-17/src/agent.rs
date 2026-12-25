//! The agent's end of the channel.

use crate::{bytes_of, server, sshd, ws_config};
use openseat_studio_agent::channel::{Mux, Role, VERSION, read_body, write_all};
use openseat_studio_types::agent::{
    MAX_STREAMS, RefusalReason, StreamOpen, StreamResult, StreamTarget,
};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// What `welcome` would carry, and the host key of this generation.
pub struct Settings {
    pub user: String,
    pub uid: u32,
    pub home: PathBuf,
    pub shell: PathBuf,
    pub runtime: PathBuf,
    pub host_key: PrivateKey,
    pub sshd: Option<PathBuf>,
    pub agent_forwarding: bool,
    pub direct_tcpip: bool,
    pub max_channels: usize,
    pub auth_timeout: Duration,
    pub idle_timeout: Option<Duration>,
    pub rekey_bytes: usize,
}

fn settings() -> Result<(String, Settings), Error> {
    let env = |name: &str| std::env::var_os(name).ok_or(format!("{name} is not set"));
    let mut seed = [0; 32];
    getrandom::fill(&mut seed)?;
    let mut settings = Settings {
        user: env("USER")?.into_string().map_err(|_| "USER")?,
        uid: rustix::process::geteuid().as_raw(),
        home: env("HOME")?.into(),
        shell: env("SHELL")?.into(),
        runtime: env("XDG_RUNTIME_DIR")?.into(),
        host_key: Ed25519Keypair::from_seed(&seed).into(),
        sshd: None,
        agent_forwarding: false,
        direct_tcpip: true,
        max_channels: 32,
        auth_timeout: Duration::from_secs(30),
        idle_timeout: None,
        rekey_bytes: 1 << 30,
    };
    let mut args = std::env::args().skip(1);
    let address = args
        .next()
        .ok_or("usage: agent ADDRESS [OPTION=VALUE]...")?;
    for arg in args {
        let (name, value) = arg.split_once('=').ok_or("an option has no value")?;
        let seconds = || value.parse().map(Duration::from_secs_f64);
        match name {
            "sshd" => settings.sshd = Some(value.into()),
            "agent-forwarding" => settings.agent_forwarding = value.parse()?,
            "direct-tcpip" => settings.direct_tcpip = value.parse()?,
            "max-channels" => settings.max_channels = value.parse()?,
            "auth-timeout" => settings.auth_timeout = seconds()?,
            "idle-timeout" => settings.idle_timeout = Some(seconds()?),
            "rekey-bytes" => settings.rekey_bytes = value.parse()?,
            _ => return Err(format!("unknown option {name}").into()),
        }
    }
    Ok((address, settings))
}

pub async fn run() -> Result<(), Error> {
    let (address, settings) = settings()?;
    let settings = Arc::new(settings);
    let ssh = Arc::new(server::config(&settings));
    let tcp = TcpStream::connect(&address).await?;
    tcp.set_nodelay(true)?;
    let url = format!("ws://{address}/agent");
    let (socket, _) =
        tokio_tungstenite::client_async_with_config(url, tcp, Some(ws_config())).await?;
    let (mux, mut inbound) = Mux::start(bytes_of(socket), Role::Agent, MAX_STREAMS as usize);
    let mut control = mux.open().await.map_err(|e| e.message)?;
    let key = settings.host_key.public_key().to_openssh()?;
    let hello = format!("{key}\n{}\n", settings.user);
    control.write_all(hello.as_bytes()).await?;
    control.flush().await?;
    while let Some(mut stream) = inbound.recv().await {
        let (settings, ssh) = (Arc::clone(&settings), Arc::clone(&ssh));
        tokio::spawn(async move {
            let Ok(body) = read_body(&mut stream).await else {
                return;
            };
            let key = match StreamOpen::decode(&body).map(|o| o.target) {
                Ok(StreamTarget::Ssh { client_public_key }) => client_public_key,
                _ => return,
            };
            let missing = settings.sshd.as_ref().is_some_and(|p| !p.exists());
            let result = if missing {
                StreamResult::refused(RefusalReason::ConnectFailed)
            } else {
                StreamResult::OPEN
            };
            let Ok(answer) = result.encode(VERSION) else {
                return;
            };
            if write_all(&mut stream, &answer).await.is_err() || missing {
                return;
            }
            match &settings.sshd {
                Some(program) => sshd::serve(&settings, program, &key, stream).await,
                None => server::serve(settings, ssh, stream).await,
            }
        });
    }
    Ok(())
}
