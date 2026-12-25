//! Stands for `openseat-studio ssh <session>`, the `ProxyCommand` of the
//! client block: pins the host key, then copies bytes. The address of the
//! server stub is in `~/.config/openseat-studio/address`; there is no token.

use futures_util::{SinkExt, StreamExt};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::{LineEnding, PrivateKey, PublicKey};
use rustix::fs::{FlockOperation, flock};
use session_ssh::{bytes_of, ws_config};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;

type Error = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() {
    let code = match run().await {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("openseat-studio: {error}");
            1
        }
    };
    // A read of standard input that waits in a thread would hold the end of
    // the runtime until the client closes it.
    std::process::exit(code);
}

async fn run() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [command, session] = args.as_slice() else {
        return Err("usage: openseat-studio ssh SESSION".into());
    };
    if command != "ssh" || !session.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err("usage: openseat-studio ssh SESSION".into());
    }
    let home = std::env::var("HOME")?;
    let dir = Path::new(&home).join(".config/openseat-studio");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let address = fs::read_to_string(dir.join("address"))?;
    let address = address.trim();
    let tcp = TcpStream::connect(address).await?;
    tcp.set_nodelay(true)?;
    let url = format!("ws://{address}/api/v1/sessions/{session}/ssh/stream");
    let (mut socket, _) =
        tokio_tungstenite::client_async_with_config(url, tcp, Some(ws_config())).await?;
    socket.send(Message::text(client_key(&dir)?)).await?;
    let Some(Ok(Message::Text(answer))) = socket.next().await else {
        return Err("the server refused the connection".into());
    };
    let answer: serde_json::Value = serde_json::from_str(&answer)?;
    let key = answer["host_public_key"].as_str().unwrap_or_default();
    if !key.starts_with("ssh-ed25519 ") || PublicKey::from_openssh(key).is_err() {
        return Err("ssh.host_key_mismatch".into());
    }
    pin(&dir, &format!("{session}.openseat-studio-ssh"), key)?;

    let (mut from, mut to) = tokio::io::split(bytes_of(socket));
    let up = async {
        let mut stdin = tokio::io::stdin();
        let mut buffer = vec![0; 32 * 1024];
        while let n @ 1.. = stdin.read(&mut buffer).await? {
            to.write_all(&buffer[..n]).await?;
            to.flush().await?;
        }
        std::io::Result::Ok(())
    };
    let down = async {
        let mut stdout = tokio::io::stdout();
        let mut buffer = vec![0; 32 * 1024];
        while let n @ 1.. = from.read(&mut buffer).await? {
            stdout.write_all(&buffer[..n]).await?;
            stdout.flush().await?;
        }
        std::io::Result::Ok(())
    };
    tokio::select! {
        done = up => done?,
        done = down => done?,
    }
    Ok(())
}

/// The public half of the key of this machine, which is made once.
fn client_key(dir: &Path) -> Result<String, Error> {
    let path = dir.join("ssh_key");
    if !path.exists() {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed)?;
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(key.to_openssh(LineEnding::LF)?.as_bytes())?;
    }
    let key = PrivateKey::from_openssh(fs::read(&path)?)?;
    Ok(key.public_key().to_openssh()?)
}

/// Replaces the line of one alias and keeps the others.
fn pin(dir: &Path, alias: &str, key: &str) -> Result<(), Error> {
    let lock = fs::File::create(dir.join("known_hosts.lock"))?;
    flock(&lock, FlockOperation::LockExclusive)?;
    let path = dir.join("known_hosts");
    let old = fs::read_to_string(&path).unwrap_or_default();
    let mut new: String = old
        .lines()
        .filter(|l| l.split(' ').next() != Some(alias))
        .map(|l| format!("{l}\n"))
        .collect();
    new.push_str(&format!("{alias} {key}\n"));
    let temporary = dir.join("known_hosts.new");
    fs::write(&temporary, new)?;
    fs::rename(&temporary, &path)?;
    Ok(())
}
