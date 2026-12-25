//! The rules of the channel, over an in-memory connection.

use std::path::Path;

use agent_channel::{
    Agent, AgentConfig, DataStream, Error, MAX_STREAMS, Session, WindowLimit, accept, dial,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy, duplex};
use tokio::net::UnixListener;

const SECRET: &str = "test-secret";

/// A session whose runtime directory holds `echo.sock`.
async fn session(runtime_dir: &Path) -> Session {
    let echo = UnixListener::bind(runtime_dir.join("echo.sock")).unwrap();
    tokio::spawn(async move {
        while let Ok((mut io, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = io.split();
                copy(&mut reader, &mut writer).await
            });
        }
    });
    let (agent_io, studio_io) = duplex(64 * 1024);
    let config = AgentConfig {
        runtime_dir: runtime_dir.to_owned(),
        window: WindowLimit::CrateDefault,
    };
    tokio::spawn(async move {
        let io = dial(agent_io, "ws://localhost/", SECRET).await?;
        Err::<(), Error>(Agent::start(io, config).await?.serve().await)
    });
    let io = accept(studio_io, |secret| secret == SECRET).await.unwrap();
    Session::start(io, WindowLimit::CrateDefault).await.unwrap()
}

async fn open(
    session: &Session,
    kind: &str,
    target: serde_json::Value,
) -> Result<DataStream, String> {
    match session.open(kind, target, "test".to_owned()).await {
        Ok(stream) => Ok(stream),
        Err(Error::StreamRefused(reason)) => Err(reason),
        Err(error) => panic!("{error}"),
    }
}

#[tokio::test]
async fn a_stream_carries_bytes_and_half_closes() {
    let dir = tempfile::tempdir().unwrap();
    let session = session(dir.path()).await;
    let target = serde_json::json!({ "path": dir.path().join("echo.sock") });
    let stream = open(&session, "unix", target).await.unwrap();
    // More than the first window, so that window updates are needed.
    let sent = vec![7; 1024 * 1024];
    let (mut reader, mut writer) = tokio::io::split(stream.io);
    let writing = tokio::spawn({
        let sent = sent.clone();
        async move {
            writer.write_all(&sent).await.unwrap();
            writer.shutdown().await.unwrap();
        }
    });
    let mut received = Vec::new();
    reader.read_to_end(&mut received).await.unwrap();
    writing.await.unwrap();
    assert!(received == sent);
}

#[tokio::test]
async fn the_agent_opens_only_what_the_rules_allow() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let _listener = UnixListener::bind(outside.path().join("other.sock")).unwrap();
    std::os::unix::fs::symlink(outside.path().join("other.sock"), dir.path().join("link")).unwrap();
    let session = session(dir.path()).await;
    let path = |path: &Path| serde_json::json!({ "path": path });
    for (kind, target, reason) in [
        (
            "unix",
            path(&outside.path().join("other.sock")),
            "target_not_allowed",
        ),
        ("unix", path(&dir.path().join("link")), "target_not_allowed"),
        ("unix", path(&dir.path().join("absent")), "connect_failed"),
        (
            "unix",
            serde_json::json!({ "path": "echo.sock" }),
            "bad_target",
        ),
        (
            "tcp",
            serde_json::json!({ "host": "10.0.0.5", "port": 80 }),
            "target_not_allowed",
        ),
        (
            "tcp",
            serde_json::json!({ "host": "localhost", "port": 80 }),
            "target_not_allowed",
        ),
        ("tcp", serde_json::json!({ "port": 80 }), "bad_target"),
    ] {
        let refused = open(&session, kind, target.clone()).await.err();
        assert_eq!(refused.as_deref(), Some(reason), "{kind} {target}");
    }
}

#[tokio::test]
async fn the_stream_limit_refuses_and_leaves_the_connection_open() {
    let dir = tempfile::tempdir().unwrap();
    let session = session(dir.path()).await;
    let target = serde_json::json!({ "path": dir.path().join("echo.sock") });
    let mut streams = Vec::new();
    for _ in 0..MAX_STREAMS {
        streams.push(open(&session, "unix", target.clone()).await.unwrap());
    }
    let refused = open(&session, "unix", target.clone()).await.err();
    assert_eq!(refused.as_deref(), Some("limit_reached"));
    streams.pop();
    assert!(open(&session, "unix", target).await.is_ok());
}

#[tokio::test]
async fn a_wrong_secret_is_refused_before_the_upgrade() {
    let (agent_io, studio_io) = duplex(64 * 1024);
    let (dialled, accepted) = tokio::join!(
        dial(agent_io, "ws://localhost/", "wrong"),
        accept(studio_io, |secret| secret == SECRET),
    );
    let Err(refused) = dialled else {
        panic!("the dial succeeded")
    };
    assert!(refused.to_string().contains("401"), "{refused}");
    assert!(accepted.is_err());
}
