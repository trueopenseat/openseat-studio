//! Stands for the PAM broker: it speaks the protocol on a socket and asks no
//! PAM. What the real one does is in `tests/e2e` of the repository.

use super::Studio;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::task::JoinHandle;

#[derive(Default)]
struct Known {
    /// The answers by operation and name. `null` is no answer at all, and a
    /// text is sent as it is, in a frame.
    answers: BTreeMap<(String, String), Value>,
    asked: Vec<Value>,
}

pub struct Broker {
    known: Arc<Mutex<Known>>,
    task: JoinHandle<()>,
    socket: std::path::PathBuf,
}

impl Broker {
    /// Listens where the server of this test looks for it.
    pub fn start(studio: &Studio) -> Self {
        let socket = studio.dir.join("pamd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let known: Arc<Mutex<Known>> = Arc::default();
        let all = known.clone();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let known = all.clone();
                tokio::spawn(async move {
                    let mut body = vec![0; stream.read_u32().await? as usize];
                    stream.read_exact(&mut body).await?;
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    let word = |name: &str| request[name].as_str().unwrap_or_default().to_owned();
                    let answer = {
                        let mut known = known.lock().unwrap();
                        let key = (word("op"), word("user"));
                        let answer = known.answers.get(&key).cloned();
                        known.asked.push(request);
                        answer.unwrap_or_else(|| json!({ "result": "ok" }))
                    };
                    let answer = match answer {
                        Value::Null => {
                            // Until the server gives up.
                            let _ = stream.read_u8().await;
                            return Ok(());
                        }
                        Value::String(text) => text,
                        answer => answer.to_string(),
                    };
                    stream.write_u32(answer.len().try_into().unwrap()).await?;
                    stream.write_all(answer.as_bytes()).await
                });
            }
        });
        Self {
            known,
            task,
            socket,
        }
    }

    /// What it says of a name from now on.
    pub fn says(&self, op: &str, name: &str, answer: Value) {
        let key = (op.to_owned(), name.to_owned());
        self.known.lock().unwrap().answers.insert(key, answer);
    }

    /// Whom it knows with the right password.
    pub fn account(&self, typed: &str, uid: u32, name: &str, groups: &[&str]) {
        let account =
            json!({ "result": "ok", "uid": uid, "name": name, "gid": uid, "groups": groups });
        self.says("authenticate", typed, account);
    }

    /// The requests since the last time.
    pub fn asked(&self) -> Vec<Value> {
        std::mem::take(&mut self.known.lock().unwrap().asked)
    }

    /// The socket stays, and nobody listens.
    pub async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
        assert!(self.socket.exists());
    }
}
