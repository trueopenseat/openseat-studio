//! What a command prints, and the status that it ends with (CLI-03, CLI-04).
//!
//! `clean`, `table` and the kinds of failure are adapted from the Hub,
//! `crates/openseat-cli/src/output.rs` at
//! 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

use openseat_studio_types::error::Error;
use serde_json::{Value, json};
use std::io::{IsTerminal, Write};

/// Why a command did not succeed.
#[derive(Debug)]
pub enum Failure {
    /// The server refused or failed, with its problem body unchanged.
    Api(Value),
    /// A command of this host refused or failed.
    Local(Vec<Error>),
    /// The report of `check` is printed and has a problem.
    #[cfg_attr(not(feature = "server"), expect(dead_code))]
    Reported,
    /// The command was used wrongly, or a file of this person is not usable.
    Usage(String),
    /// No token is held, or a sign-in was not approved.
    NotSignedIn(String),
    /// No usable answer came.
    Unreachable(String),
}

pub type Result<T, E = Failure> = std::result::Result<T, E>;

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Local(vec![error])
    }
}

/// Every authentication and access refusal is 3, and every other one is 1.
fn refusal(code: &str) -> u8 {
    if code == "access.denied" || code.starts_with("auth.") {
        3
    } else {
        1
    }
}

impl Failure {
    pub fn usage(message: impl Into<String>) -> Self {
        Self::Usage(message.into())
    }

    /// The code of a refusal.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Api(body) => body.get("code").and_then(Value::as_str),
            Self::Local(errors) => errors.first().map(|e| e.code.as_str()),
            _ => None,
        }
    }

    /// The exit status.
    pub fn status(&self) -> u8 {
        match self {
            Self::Api(_) | Self::Local(_) => refusal(self.code().unwrap_or_default()),
            Self::Reported => 1,
            Self::Usage(_) => 2,
            Self::NotSignedIn(_) => 3,
            Self::Unreachable(_) => 4,
        }
    }

    /// Reports it on standard error.
    pub fn print(&self, as_json: bool) {
        let pointer = |code: &str| format!("See: openseat-studio error explain {}", clean(code));
        let line = |code: &str, message: &str| {
            if as_json {
                json!({ "code": code, "detail": message }).to_string()
            } else {
                format!(
                    "error: {}: {}\n{}",
                    clean(code),
                    clean(message),
                    pointer(code)
                )
            }
        };
        match self {
            Self::Api(body) if as_json => eprintln!("{body}"),
            Self::Api(body) => {
                let text = |name: &str| body.get(name).and_then(Value::as_str).unwrap_or_default();
                eprintln!("{}", line(text("code"), text("detail")));
                if !text("request_id").is_empty() {
                    eprintln!("Request: {}", clean(text("request_id")));
                }
            }
            Self::Local(errors) => {
                for error in errors {
                    eprintln!("{}", line(error.code.as_str(), &error.message));
                }
            }
            Self::Reported => {}
            Self::Usage(m) | Self::NotSignedIn(m) | Self::Unreachable(m) => {
                if as_json {
                    eprintln!("{}", json!({ "detail": m }));
                } else {
                    eprintln!("error: {m}");
                }
            }
        }
    }
}

/// How the answer is printed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// The form of the API.
    Json,
    /// For a person. No program may read it.
    Human,
}

/// Writes to standard output. A reader that went away ends the command
/// quietly, as it does for other programs.
pub fn say(text: &str) {
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{text}").and_then(|()| out.flush()).is_err() {
        std::process::exit(0);
    }
}

pub fn say_json(value: &impl serde::Serialize) -> Result<()> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|_| Failure::usage("the answer could not be written as JSON"))?;
    say(&text);
    Ok(())
}

/// Text of the server without the characters that move the cursor, colour
/// the terminal, or hide or reorder what stands around them.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| {
            if (c.is_control() && c != '\t') || is_format(c) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// The format characters of Unicode and the two separators.
const fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// Rows under headers, in columns as wide as their widest cell.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let head = headers.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>();
    let rows: Vec<Vec<String>> = std::iter::once(head)
        .chain(
            rows.iter()
                .map(|row| row.iter().map(|cell| clean(cell)).collect()),
        )
        .collect();
    let width = |column: usize| {
        rows.iter()
            .filter_map(|r| r.get(column))
            .map(|cell| cell.chars().count())
            .max()
            .unwrap_or(0)
    };
    let widths: Vec<usize> = (0..headers.len()).map(width).collect();
    let line = |row: &Vec<String>| {
        let cells = row.iter().zip(&widths);
        let padded: Vec<String> = cells.map(|(cell, w)| format!("{cell:<w$}")).collect();
        padded.join("  ").trim_end().to_owned()
    };
    rows.iter().map(line).collect::<Vec<_>>().join("\n")
}

/// Names and values under each other.
pub fn facts(rows: &[(&str, String)]) -> String {
    let width = rows.iter().map(|(name, _)| name.len() + 1).max();
    let width = width.unwrap_or(0);
    let line =
        |(name, value): &(&str, String)| format!("{:<width$} {}", format!("{name}:"), clean(value));
    rows.iter().map(line).collect::<Vec<_>>().join("\n")
}

/// The value, or `-` where the server has none. Nothing is shown as zero
/// that is not known.
pub fn opt(value: Option<impl ToString>) -> String {
    value.map_or_else(|| "-".to_owned(), |v| v.to_string())
}

/// Asks for a destructive command (CLI-05). `what` names the object, and
/// `names` are the answers that confirm it.
pub fn confirm(what: &str, names: &[&str], yes: bool) -> Result<()> {
    if yes {
        eprintln!("{}", clean(what));
        return Ok(());
    }
    can_ask()?;
    eprint!(
        "{}\nType {} to go on: ",
        clean(what),
        clean(&names.join(" or "))
    );
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    agrees(&line, names)
}

fn agrees(answer: &str, names: &[&str]) -> Result<()> {
    if names.contains(&answer.trim()) {
        Ok(())
    } else {
        Err(Failure::usage("not confirmed; nothing was done"))
    }
}

/// Refuses where nobody can answer a question.
pub fn can_ask() -> Result<()> {
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        Ok(())
    } else {
        Err(Failure::usage(
            "this command needs a confirmation and there is no terminal to ask on; name the object and add --yes",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::error::ErrorCode;

    #[test]
    fn a_refusal_has_the_status_of_its_kind() {
        let of = |code| Failure::from(Error::of(code)).status();
        assert_eq!(of(ErrorCode::AccessDenied), 3);
        assert_eq!(of(ErrorCode::AuthInvalidToken), 3);
        assert_eq!(of(ErrorCode::SessionLimitReached), 1);
        assert_eq!(
            Failure::Api(json!({"code": "auth.reauth_required"})).status(),
            3
        );
        assert_eq!(
            Failure::Api(json!({"code": "later.word", "fault": "caller"})).status(),
            1
        );
        assert_eq!(Failure::usage("x").status(), 2);
        assert_eq!(Failure::NotSignedIn(String::new()).status(), 3);
        assert_eq!(Failure::Unreachable(String::new()).status(), 4);
    }

    #[test]
    fn text_of_the_server_cannot_move_the_cursor_or_hide() {
        assert_eq!(clean("a\u{1b}[31mb\rc\u{202E}d"), "a [31mb c d");
        assert_eq!(clean("Zürich\t東京"), "Zürich\t東京");
        assert_eq!(
            table(&["A", "B"], &[vec!["x\n".into(), "y".into()]]),
            "A   B\nx   y"
        );
    }

    #[test]
    fn only_a_name_that_is_shown_confirms() {
        assert!(agrees("quiet-otter\n", &["quiet-otter", "id"]).is_ok());
        for no in ["", "y\n", "yes\n", "quiet\n"] {
            assert_eq!(agrees(no, &["quiet-otter"]).unwrap_err().status(), 2);
        }
    }
}
