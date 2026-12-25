//! Which traffic is the input of a person (part 53). It differs by session
//! type. What asks, polls or keeps a connection open is none, and where it
//! cannot be told, it counts: that keeps a session running and stops none.

use http::Method;
use serde::Deserialize;

/// The most of a message that is looked at.
const LOOK: usize = 1 << 20;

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
    fn is_input(self, text: bool, message: &[u8]) -> bool {
        match self {
            Self::Binary => !text,
            Self::Ttyd => message.first() == Some(&b'0'),
            Self::Kernel => kernel_message(text, message).is_none_or(|kind| kind == EXECUTE),
            Self::JupyterTerminal => terminal_message(message).is_none_or(|kind| kind == STDIN),
            Self::Nothing => false,
            Self::Everything => true,
        }
    }

    /// Whether the message can be judged by its beginning alone.
    fn needs_no_more(self, beginning: &[u8]) -> bool {
        match self {
            Self::Binary | Self::Nothing | Self::Everything => true,
            Self::Ttyd => !beginning.is_empty(),
            Self::Kernel | Self::JupyterTerminal => false,
        }
    }
}

/// Looks for input in the messages of one socket, which come in parts.
pub(crate) struct Watch {
    socket: Socket,
    /// The beginning of a message that is not judged yet, up to [`LOOK`].
    head: Vec<u8>,
    /// Whether the message that comes in now is judged.
    judged: bool,
}

impl Watch {
    pub(crate) fn new(socket: Socket) -> Self {
        Self {
            socket,
            head: Vec::new(),
            judged: false,
        }
    }

    /// Takes the next part of a message, and says once for each message that
    /// is input that it is. A message that is cut off before it can be judged
    /// was never whole at the product and is none.
    pub(crate) fn part(&mut self, text: bool, part: &[u8], last: bool) -> bool {
        let part = &part[..part.len().min(LOOK - self.head.len())];
        let mut input = false;
        if !self.judged {
            let enough = last
                || self.head.len() + part.len() == LOOK
                || (self.head.is_empty() && self.socket.needs_no_more(part));
            if enough {
                input = if self.head.is_empty() {
                    self.socket.is_input(text, part)
                } else {
                    self.head.extend_from_slice(part);
                    self.socket.is_input(text, &self.head)
                };
                self.head = Vec::new();
            } else {
                self.head.extend_from_slice(part);
            }
            self.judged = enough;
        }
        if last {
            self.judged = false;
        }
        input
    }
}

/// The first member of a message to a terminal of Jupyter, such as
/// `["stdin", "ls"]` or `["set_size", 24, 80]`. `None` where it cannot be read.
fn terminal_message(message: &[u8]) -> Option<String> {
    let whole: Vec<serde_json::Value> = serde_json::from_slice(message).ok()?;
    Some(whole.first()?.as_str()?.to_owned())
}

/// The type of a message to a kernel. `None` where it cannot be read.
fn kernel_message(text: bool, data: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Header {
        msg_type: String,
    }
    #[derive(Deserialize)]
    struct Whole {
        header: Header,
    }
    if text {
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

    fn message_text(text: &str) -> (bool, Vec<u8>) {
        (true, text.into())
    }
    fn binary_message(data: Vec<u8>) -> (bool, Vec<u8>) {
        (false, data)
    }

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
        let counts = |kind, path, (text, data): (bool, Vec<u8>)| {
            Kind::of(kind).socket(path).is_input(text, &data)
        };
        assert!(counts("code-server", "/", binary_message(vec![1])));
        assert!(!counts("code-server", "/", message_text("x")));
        assert!(counts("terminal", "/ws", binary_message(b"0ls".to_vec())));
        assert!(counts("terminal", "/ws", message_text("0ls")));
        for other in ["1{\"columns\":80}", "2", "3", "{\"AuthToken\":\"\"}", ""] {
            assert!(!counts("terminal", "/ws", message_text(other)), "{other}");
        }
        assert!(counts("pluto", "/", message_text("")));
    }

    #[test]
    fn typing_in_a_terminal_of_jupyter_counts() {
        let counts = |path, text: &str| Kind::Jupyter.socket(path).is_input(true, text.as_bytes());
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
        let counts =
            |path, (text, data): (bool, Vec<u8>)| Kind::Jupyter.socket(path).is_input(text, &data);
        let text = |kind: &str| message_text(&format!(r#"{{"header":{{"msg_type":"{kind}"}}}}"#));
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
            binary_message(head)
        };
        assert!(counts(kernel, binary(r#"{"msg_type":"execute_request"}"#)));
        assert!(!counts(
            kernel,
            binary(r#"{"msg_type":"comm_info_request"}"#)
        ));
        // What cannot be read counts.
        for odd in [vec![], vec![0; 7], vec![0xff; 64], vec![0; 64]] {
            assert!(counts(kernel, binary_message(odd)));
        }
        assert!(counts(kernel, message_text("no JSON")));
    }

    /// A message in parts is judged as a whole one is, once.
    #[test]
    fn parts_are_judged_as_their_message() {
        let kernel = |kind: &str| format!(r#"{{"header":{{"msg_type":"{kind}"}}}}"#);
        for (socket, text, message, input) in [
            (Socket::Binary, false, "x".to_owned(), true),
            (Socket::Binary, true, "x".to_owned(), false),
            (Socket::Ttyd, false, "0ls".to_owned(), true),
            (Socket::Ttyd, false, "10".to_owned(), false),
            (Socket::Kernel, true, kernel("execute_request"), true),
            (Socket::Kernel, true, kernel("kernel_info_request"), false),
            (
                Socket::JupyterTerminal,
                true,
                r#"["stdin","l"]"#.to_owned(),
                true,
            ),
            (
                Socket::JupyterTerminal,
                true,
                r#"["set_size",1]"#.to_owned(),
                false,
            ),
            (Socket::Nothing, true, "x".to_owned(), false),
            (Socket::Everything, true, "x".to_owned(), true),
        ] {
            let mut watch = Watch::new(socket);
            // Twice, because the second must not know of the first.
            for _ in 0..2 {
                let mut told = usize::from(watch.part(text, b"", false));
                for byte in message.as_bytes() {
                    told += usize::from(watch.part(text, &[*byte], false));
                }
                told += usize::from(watch.part(text, b"", true));
                assert_eq!(told, usize::from(input), "{socket:?} {message}");
                assert!(watch.head.capacity() == 0);
            }
        }
    }

    /// No more than the first MiB is kept and looked at, and what cannot be
    /// told from that counts.
    #[test]
    fn a_long_message_is_judged_by_its_beginning() {
        let mut watch = Watch::new(Socket::JupyterTerminal);
        let part = vec![b' '; 300_000];
        let mut told = 0;
        for _ in 0..50 {
            told += usize::from(watch.part(true, &part, false));
            assert!(watch.head.len() <= LOOK);
        }
        told += usize::from(watch.part(true, br#"["set_size",1]"#, true));
        assert_eq!(told, 1);
        assert!(!watch.part(true, br#"["set_size",1]"#, true));
        // The type of a binary message to a kernel stands at its beginning.
        let header = br#"{"msg_type":"comm_msg"}"#;
        let at = 48 + header.len() as u64;
        let mut head: Vec<u8> = [5, 48, 48, at, at, at].map(u64::to_le_bytes).concat();
        head.extend(header);
        head.resize(2 << 20, 0);
        let mut watch = Watch::new(Socket::Kernel);
        assert!(!watch.part(false, &head, false));
        assert!(!watch.part(false, b"", true));
    }
}
