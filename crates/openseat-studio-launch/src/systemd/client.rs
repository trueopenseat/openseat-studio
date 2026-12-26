//! The client of the root helper: one connection, one request, one reply.

use super::soon;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::frame;
use openseat_studio_types::helper::{
    Call, ContainerLogs, ContainerStatus, Lines, Operation, Request, SessionLogs, SessionStatus,
    decode_reply,
};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::launcher::{ContainerMode, ObjectRef, ObjectStatus, deadline_passed};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// The helper gets this long to send its answer after the operation's own
/// deadline.
const MARGIN: Duration = Duration::from_secs(2);

/// Speaks to the helper on its socket.
#[derive(Clone, Debug)]
pub struct HelperClient {
    socket: PathBuf,
}

impl HelperClient {
    /// A client of this socket.
    #[must_use]
    pub const fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    /// Asks once. A helper that cannot be reached is `launcher.unavailable`;
    /// an answer that does not come in time is `on_timeout` with
    /// `deadline: true`, because the operation may still have happened.
    pub async fn call<C: Call>(
        &self,
        call: C,
        deadline: Instant,
        on_timeout: ErrorCode,
    ) -> Result<C::Answer> {
        if Instant::now() >= deadline {
            return Err(deadline_passed(on_timeout));
        }
        let operation: Operation = call.into();
        let end = deadline.min(Instant::now() + operation.deadline() + MARGIN);
        let request = Request {
            id: RequestId::new(),
            operation,
        };
        let bytes = request.encode()?;
        tokio::time::timeout_at(end.into(), self.exchange(&bytes))
            .await
            .map_err(|_| deadline_passed(on_timeout))?
            .map_err(|error| {
                tracing::warn!(operation = request.operation.name(), %error, "the launch helper did not answer");
                Error::new(ErrorCode::LauncherUnavailable, "The launch helper cannot be reached.")
            })
            .and_then(|body| decode_reply::<C>(request.id, &body))
    }

    /// The status of one incarnation, of a unit or of a container.
    pub(crate) async fn status(
        &self,
        mode: Option<ContainerMode>,
        object: ObjectRef,
    ) -> Result<ObjectStatus> {
        let code = ErrorCode::LauncherUnavailable;
        let (backend, object_name, nonce) = (object.backend, object.name, object.nonce);
        let answer = match mode {
            None => {
                let ask = SessionStatus {
                    backend,
                    object_name,
                    nonce,
                };
                self.call(ask, soon(), code).await
            }
            Some(container_mode) => {
                let ask = ContainerStatus {
                    backend,
                    container_mode,
                    object_name,
                    nonce,
                };
                self.call(ask, soon(), code).await
            }
        };
        Ok(answer?.status)
    }

    /// A page of the output of one incarnation.
    pub(crate) async fn lines(
        &self,
        mode: Option<ContainerMode>,
        ask: SessionLogs,
    ) -> Result<Lines> {
        let code = ErrorCode::LauncherUnavailable;
        let Some(container_mode) = mode else {
            return self.call(ask, soon(), code).await;
        };
        let ask = ContainerLogs {
            backend: ask.backend,
            container_mode,
            object_name: ask.object_name,
            nonce: ask.nonce,
            since: ask.since,
            tail: ask.tail,
            cursor: ask.cursor,
        };
        self.call(ask, soon(), code).await
    }

    async fn exchange(&self, request: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut stream = UnixStream::connect(&self.socket).await?;
        stream.write_all(request).await?;
        let mut head = [0; 4];
        stream.read_exact(&mut head).await?;
        let len = frame::body_len(head).map_err(std::io::Error::other)?;
        let mut body = vec![0; len];
        stream.read_exact(&mut body).await?;
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::helper::{Ping, Pong, encode_reply};

    async fn answer_with(
        reply: impl Fn(Request) -> Vec<u8> + Send + 'static,
    ) -> (HelperClient, PathBuf) {
        let path = std::env::temp_dir().join(format!("studio-{}.sock", RequestId::new()));
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let len = stream.read_u32().await.unwrap();
            let mut body = vec![0; len as usize];
            stream.read_exact(&mut body).await.unwrap();
            stream
                .write_all(&reply(Request::decode(&body).unwrap()))
                .await
                .unwrap();
        });
        (HelperClient::new(path.clone()), path)
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[tokio::test]
    async fn an_answer_and_a_refusal_come_through() {
        let pong = |r: Request| {
            encode_reply(
                Some(r.id),
                &Ok(Pong {
                    helper_version: "1".into(),
                }),
            )
            .unwrap()
        };
        let (client, path) = answer_with(pong).await;
        let got = client
            .call(Ping {}, soon(), ErrorCode::LauncherUnavailable)
            .await
            .unwrap();
        assert_eq!(got.helper_version, "1");
        std::fs::remove_file(path).unwrap();

        let refuse = |r: Request| {
            encode_reply::<Pong>(Some(r.id), &Err(Error::of(ErrorCode::AccessDenied))).unwrap()
        };
        let (client, path) = answer_with(refuse).await;
        let error = client
            .call(Ping {}, soon(), ErrorCode::LauncherUnavailable)
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::AccessDenied);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn no_helper_and_no_answer_are_told_apart() {
        let client = HelperClient::new("/nonexistent/helper.sock".into());
        let error = client
            .call(Ping {}, soon(), ErrorCode::LauncherStartFailed)
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherUnavailable);

        let path = std::env::temp_dir().join(format!("studio-{}.sock", RequestId::new()));
        let _silent = tokio::net::UnixListener::bind(&path).unwrap();
        let error = HelperClient::new(path.clone())
            .call(
                Ping {},
                Instant::now() + Duration::from_millis(50),
                ErrorCode::LauncherStartFailed,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherStartFailed);
        assert_eq!(error.detail["deadline"], true);
        std::fs::remove_file(path).unwrap();
    }
}
