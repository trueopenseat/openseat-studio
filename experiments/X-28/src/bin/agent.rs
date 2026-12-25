//! The agent of a session, reduced to its channel.
//!
//! `agent (tcp:HOST:PORT | unix:PATH) RUNTIME_DIR SECRET_FILE [WINDOW_GROWTH]`

use std::path::PathBuf;
use std::time::Duration;

use agent_channel::{Agent, AgentConfig, Error, Result, WindowLimit, dial};
use tokio::net::{TcpStream, UnixStream};
use tokio::time::{Instant, sleep};

const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(30);

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (address, runtime_dir, secret_file, window) = match args.as_slice() {
        [address, dir, secret] => (address, dir, secret, WindowLimit::CrateDefault),
        [address, dir, secret, growth] => match growth.parse() {
            Ok(growth) => (address, dir, secret, WindowLimit::Growth(growth)),
            Err(_) => return usage(),
        },
        _ => return usage(),
    };
    let secret = match std::fs::read_to_string(secret_file) {
        Ok(secret) => secret.trim().to_owned(),
        Err(error) => {
            eprintln!("agent: cannot read the secret: {error}");
            return std::process::ExitCode::FAILURE;
        }
    };

    let mut wait = FIRST_WAIT;
    loop {
        let started = Instant::now();
        let config = AgentConfig {
            runtime_dir: PathBuf::from(runtime_dir),
            window,
        };
        let error = match connect(address, &secret, config).await {
            Ok(agent) => {
                eprintln!("agent: connected");
                agent.serve().await
            }
            Err(error) => error,
        };
        eprintln!("agent: {error}; next attempt in {wait:?}");
        sleep(wait).await;
        // A connection that lived starts the back-off again.
        wait = if started.elapsed() > LONGEST_WAIT {
            FIRST_WAIT
        } else {
            (wait * 2).min(LONGEST_WAIT)
        };
    }
}

fn usage() -> std::process::ExitCode {
    eprintln!("usage: agent (tcp:HOST:PORT | unix:PATH) RUNTIME_DIR SECRET_FILE [WINDOW_GROWTH]");
    std::process::ExitCode::from(2)
}

async fn connect(address: &str, secret: &str, config: AgentConfig) -> Result<Agent> {
    if let Some(path) = address.strip_prefix("unix:") {
        let io = UnixStream::connect(path).await?;
        let url = "ws://localhost/api/v1/agent/connect";
        Agent::start(dial(io, url, secret).await?, config).await
    } else if let Some(host) = address.strip_prefix("tcp:") {
        let io = TcpStream::connect(host).await?;
        io.set_nodelay(true)?;
        let url = format!("ws://{host}/api/v1/agent/connect");
        Agent::start(dial(io, &url, secret).await?, config).await
    } else {
        Err(Error::Protocol("the address is neither unix: nor tcp:"))
    }
}
