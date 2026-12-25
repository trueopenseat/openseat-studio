//! The Studio's end of the channel, for the product experiments.
//!
//! `studio AGENT_SOCKET FRONT_SOCKET TARGET_SOCKET SECRET_FILE`
//!
//! It accepts one agent at a time on AGENT_SOCKET, and turns every connection
//! to FRONT_SOCKET into one `unix` stream to TARGET_SOCKET in the session.

use std::io;

use agent_channel::{Result, Session, WindowLimit, accept};
use tokio::io::copy_bidirectional;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

#[tokio::main]
async fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [agent_socket, front_socket, target, secret_file] = args.as_slice() else {
        eprintln!("usage: studio AGENT_SOCKET FRONT_SOCKET TARGET_SOCKET SECRET_FILE");
        std::process::exit(2);
    };
    let secret = std::fs::read_to_string(secret_file)?.trim().to_owned();
    let agents = UnixListener::bind(agent_socket)?;
    let front = UnixListener::bind(front_socket)?;
    let (current, session) = watch::channel(None::<Session>);

    tokio::spawn(serve_front(front, target.clone(), session));
    loop {
        let (io, _) = agents.accept().await?;
        let uid = io.peer_cred()?.uid();
        match start(io, &secret).await {
            Ok(session) => {
                eprintln!("studio: agent of uid {uid} connected");
                current.send_replace(Some(session.clone()));
                session.ended().await;
                current.send_replace(None);
                eprintln!("studio: agent gone");
            }
            Err(error) => eprintln!("studio: agent of uid {uid} refused: {error}"),
        }
    }
}

async fn start(io: UnixStream, secret: &str) -> Result<Session> {
    // A plain comparison is enough here: the secret of a test run is no secret.
    let io = accept(io, |presented| presented == secret).await?;
    Session::start(io, WindowLimit::CrateDefault).await
}

async fn serve_front(
    front: UnixListener,
    target: String,
    session: watch::Receiver<Option<Session>>,
) {
    let mut count: u64 = 0;
    while let Ok((browser_side, _)) = front.accept().await {
        count += 1;
        let session = session.borrow().clone();
        let target = target.clone();
        tokio::spawn(async move {
            if let Err(error) = relay(browser_side, session, &target, count).await {
                eprintln!("studio: stream {count}: {error}");
            }
        });
    }
}

async fn relay(
    mut browser_side: UnixStream,
    session: Option<Session>,
    target: &str,
    count: u64,
) -> Result<()> {
    let session = session.ok_or(agent_channel::Error::Closed)?;
    let mut stream = session
        .open(
            "unix",
            serde_json::json!({ "path": target }),
            count.to_string(),
        )
        .await?;
    copy_bidirectional(&mut browser_side, &mut stream.io).await?;
    Ok(())
}
