//! Which traffic is the input of a person (part 53). It differs by session
//! type. What asks, polls or keeps a connection open is none, and where it
//! cannot be told, it counts: that keeps a session running and stops none.

use http::Method;
use serde::Deserialize;
use tokio_tungstenite::tungstenite::Message;

/// How a product shows that a person works in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// An open editor counts (DL-249). A limit for the size of a message does
    /// not help: X-08 found that an untouched editor sends larger messages
    /// than somebody who types in its terminal.
    CodeServer,
    /// ttyd.
    Terminal,
    Jupyter,
    Other,
}

/// What a message on one socket says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Socket {
    Binary,
    /// The first byte is the command, and `0` is input.
    Ttyd,
    /// The channels of a Jupyter kernel.
    Kernel,
    /// A terminal of Jupyter.
    JupyterTerminal,
    Nothing,
    Everything,
}

const EXECUTE: &str = "execute_request";
const STDIN: &str = "stdin";

impl Kind {
    pub(crate) fn of(session_type: &str) -> Self {
        match session_type {
            "code-server" => Self::CodeServer,
            "terminal" => Self::Terminal,
            "jupyterlab" | "jupyter-notebook" => Self::Jupyter,
            _ => Self::Other,
        }
    }

    /// Whether a plain request is input.
    pub(crate) fn is_input(self, method: &Method, path: &str) -> bool {
        match self {
            Self::CodeServer | Self::Terminal => false,
            Self::Jupyter => {
                path.starts_with("/api/")
                    && matches!(
                        *method,
                        Method::PUT | Method::POST | Method::PATCH | Method::DELETE
                    )
            }
            Self::Other => !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS),
        }
    }

    pub(crate) fn socket(self, path: &str) -> Socket {
        match self {
            Self::CodeServer => Socket::Binary,
            Self::Terminal => Socket::Ttyd,
            Self::Jupyter => {
                let one = |id: &str| !id.is_empty() && !id.contains('/');
                let kernel = path
                    .strip_prefix("/api/kernels/")
                    .and_then(|rest| rest.strip_suffix("/channels"));
                let terminal = path.strip_prefix("/terminals/websocket/");
                if kernel.is_some_and(one) {
                    Socket::Kernel
                } else if terminal.is_some_and(one) {
                    Socket::JupyterTerminal
                } else {
                    Socket::Nothing
                }
            }
            Self::Other => Socket::Everything,
        }
    }
}

impl Socket {
    /// Whether a message of the browser is input.
    pub(crate) fn is_input(self, message: &Message) -> bool {
        if !(message.is_text() || message.is_binary()) {
            return false;
        }
        match self {
            Self::Binary => message.is_binary(),
            Self::Ttyd => bytes(message).first() == Some(&b'0'),
            Self::Kernel => kernel_message(message).is_none_or(|kind| kind == EXECUTE),
            Self::JupyterTerminal => terminal_message(message).is_none_or(|kind| kind == STDIN),
            Self::Nothing => false,
            Self::Everything => true,
        }
    }
}

fn bytes(message: &Message) -> &[u8] {
    match message {
        Message::Text(text) => text.as_bytes(),
        Message::Binary(data) => data,
        _ => &[],
    }
}

/// The first member of a message to a terminal of Jupyter, such as
/// `["stdin", "ls"]` or `["set_size", 24, 80]`. `None` where it cannot be read.
fn terminal_message(message: &Message) -> Option<String> {
    let whole: Vec<serde_json::Value> = serde_json::from_slice(bytes(message)).ok()?;
    Some(whole.first()?.as_str()?.to_owned())
}

/// The type of a message to a kernel. `None` where it cannot be read.
fn kernel_message(message: &Message) -> Option<String> {
    #[derive(Deserialize)]
    struct Header {
        msg_type: String,
    }
    #[derive(Deserialize)]
    struct Whole {
        header: Header,
    }
    let data = bytes(message);
    if message.is_text() {
        return Some(serde_json::from_slice::<Whole>(data).ok()?.header.msg_type);
    }
    // The protocol `v1.kernel.websocket.jupyter.org`: the number of offsets
    // and the offsets, each of eight bytes, then the channel, the header and
    // the rest.
    let number = |at: usize| {
        let eight = data.get(at..at.checked_add(8)?)?;
        usize::try_from(u64::from_le_bytes(eight.try_into().ok()?)).ok()
    };
    if number(0)? < 3 {
        return None;
    }
    let header = data.get(number(16)?..number(24)?)?;
    Some(serde_json::from_slice::<Header>(header).ok()?.msg_type)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_count_by_type() {
        let counts = |kind, method: &Method, path| Kind::of(kind).is_input(method, path);
        for kind in ["code-server", "terminal"] {
            assert!(!counts(kind, &Method::POST, "/api/x"));
        }
        for kind in ["jupyterlab", "jupyter-notebook"] {
            for method in [&Method::PUT, &Method::POST, &Method::PATCH, &Method::DELETE] {
                assert!(counts(kind, method, "/api/contents/a.ipynb"));
                assert!(!counts(kind, method, "/lab/api/workspaces/a"));
            }
            assert!(!counts(kind, &Method::GET, "/api/kernels"));
        }
        assert!(counts("pluto", &Method::POST, "/open"));
        assert!(!counts("pluto", &Method::GET, "/ping"));
        assert!(!counts("pluto", &Method::HEAD, "/"));
    }

    /// AT-SESS-09-3: what a client sends by itself is no input.
    #[test]
    fn messages_count_by_type() {
        let counts = |kind, path, message: Message| Kind::of(kind).socket(path).is_input(&message);
        assert!(counts("code-server", "/", Message::binary(vec![1])));
        assert!(!counts("code-server", "/", Message::text("x")));
        assert!(counts("terminal", "/ws", Message::binary(b"0ls".to_vec())));
        assert!(counts("terminal", "/ws", Message::text("0ls")));
        for other in ["1{\"columns\":80}", "2", "3", "{\"AuthToken\":\"\"}", ""] {
            assert!(!counts("terminal", "/ws", Message::text(other)), "{other}");
        }
        assert!(counts("pluto", "/", Message::text("")));
        for kind in ["code-server", "terminal", "pluto"] {
            assert!(!counts(kind, "/", Message::Ping(b"0".to_vec().into())));
            assert!(!counts(kind, "/", Message::Pong(b"0".to_vec().into())));
        }
    }

    #[test]
    fn typing_in_a_terminal_of_jupyter_counts() {
        let counts = |path, text: &str| Kind::Jupyter.socket(path).is_input(&Message::text(text));
        let terminal = "/terminals/websocket/1";
        for input in [r#"["stdin", "l"]"#, "", "no JSON", "[]", "[7]", "{}"] {
            assert!(counts(terminal, input), "{input}");
        }
        assert!(!counts(terminal, r#"["set_size", 24, 80, 600, 900]"#));
        for other in [
            "/terminals/websocket/",
            "/terminals/websocket/1/2",
            "/terminals/1",
        ] {
            assert!(!counts(other, r#"["stdin", "l"]"#), "{other}");
        }
    }

    #[test]
    fn a_kernel_is_used_where_code_is_run() {
        let kernel = "/api/kernels/7f/channels";
        let counts = |path, message| Kind::Jupyter.socket(path).is_input(&message);
        let text = |kind: &str| Message::text(format!(r#"{{"header":{{"msg_type":"{kind}"}}}}"#));
        assert!(counts(kernel, text("execute_request")));
        assert!(!counts(kernel, text("kernel_info_request")));
        assert!(!counts("/api/events/subscribe", text("execute_request")));
        assert!(!counts("/api/kernels//channels", text("execute_request")));

        let binary = |header: &str| {
            let parts = ["shell", header, "{}", "{}", "{}"];
            let mut at = 8 * (parts.len() as u64 + 2);
            let mut head = (parts.len() as u64 + 1).to_le_bytes().to_vec();
            head.extend(at.to_le_bytes());
            for part in parts {
                at += part.len() as u64;
                head.extend(at.to_le_bytes());
            }
            head.extend(parts.concat().bytes());
            Message::binary(head)
        };
        assert!(counts(kernel, binary(r#"{"msg_type":"execute_request"}"#)));
        assert!(!counts(
            kernel,
            binary(r#"{"msg_type":"comm_info_request"}"#)
        ));
        // What cannot be read counts.
        for odd in [vec![], vec![0; 7], vec![0xff; 64], vec![0; 64]] {
            assert!(counts(kernel, Message::binary(odd)));
        }
        assert!(counts(kernel, Message::text("no JSON")));
    }
}
