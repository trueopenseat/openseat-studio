//! Questions to Podman, each in a short unit that runs as the person
//! (HLPR-05), and what its answers say.

use super::super::bus::Phase;
use super::super::host::{Host, POLL};
use super::command;
use super::holder::Holders;
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::id::RequestId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::deadline_passed;
use openseat_studio_types::names;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::net::unix::pipe::Receiver;
use tokio::sync::{OwnedMutexGuard, Semaphore};
use zbus::zvariant::{Fd, Value};

/// The most that a question reads of an answer.
const MOST: usize = 1 << 20;
const MOST_WORDS: usize = 16 << 10;
/// The most of one text in an answer about containers. What an image or a
/// person puts there is cut, and no text of the Studio is as long.
const MOST_OF_ONE: usize = 200;
/// Questions that one request asks at once.
const AT_ONCE: usize = 8;

/// What Podman said.
#[derive(Debug, Default)]
pub struct Output {
    /// The exit status, where it ended by itself.
    pub status: Option<i32>,
    pub text: Vec<u8>,
    /// What it wrote to its other output.
    pub words: Vec<u8>,
    /// Whether there was more than is read, and the same of the words.
    pub cut: bool,
    pub words_cut: bool,
}

impl Output {
    pub fn said(&self) -> String {
        String::from_utf8_lossy(&self.words).trim().to_owned()
    }
}

/// One request of the server. It can ask Podman in several steps.
#[derive(Clone, Copy)]
pub struct Call {
    pub deadline: Instant,
    /// What a refusal of Podman is for this request.
    pub code: ErrorCode,
    pub since: Instant,
    /// Whether it changes nothing. It then leaves a person alone for whom
    /// Podman was not to be repaired a moment ago.
    pub reads: bool,
}

impl Call {
    pub fn new(deadline: Instant, code: ErrorCode) -> Self {
        Self {
            deadline,
            code,
            since: Instant::now(),
            reads: false,
        }
    }

    pub fn reading(deadline: Instant) -> Self {
        Self {
            reads: true,
            ..Self::new(deadline, ErrorCode::LauncherUnavailable)
        }
    }

    /// The same request, with another time for its next step.
    pub const fn until(self, deadline: Instant) -> Self {
        Self { deadline, ..self }
    }
}

/// A step of a request with everything that it asks.
pub struct Asking<'a> {
    pub host: &'a Host,
    pub holders: &'a Holders,
    pub call: Call,
    request: RequestId,
    count: AtomicU32,
    places: Semaphore,
    /// Whether this request has the turn of the person already.
    has_turn: bool,
    most_words: usize,
}

impl<'a> Asking<'a> {
    pub fn new(host: &'a Host, holders: &'a Holders, call: Call) -> Self {
        Self {
            host,
            holders,
            call,
            request: RequestId::new(),
            count: AtomicU32::new(0),
            places: Semaphore::new(AT_ONCE),
            has_turn: false,
            most_words: MOST_WORDS,
        }
    }

    pub fn with_turn(mut self) -> Self {
        self.has_turn = true;
        self
    }

    /// Reads as much of the other output as of the first. In a log it is no
    /// less of the answer.
    pub fn with_both_outputs(mut self) -> Self {
        self.most_words = MOST;
        self
    }

    fn left(&self) -> Duration {
        self.call.deadline.saturating_duration_since(Instant::now())
    }

    pub fn late(&self) -> Error {
        deadline_passed(self.call.code)
    }

    /// The turn of the person, unless this request has it.
    pub async fn turn(&self, who: &PosixIdentity) -> Result<Option<OwnedMutexGuard<()>>> {
        if self.has_turn {
            return Ok(None);
        }
        let turn = tokio::time::timeout(self.left(), self.holders.turns.take(who.uid));
        turn.await.map(Some).map_err(|_| self.late())
    }

    pub async fn once(&self, who: &PosixIdentity, argv: &[String]) -> Result<Output> {
        let failed = |why: std::io::Error| {
            tracing::error!(error = %why, "a pipe cannot be made");
            Error::of(ErrorCode::InternalUnexpected)
        };
        let _place = self.places.acquire().await.map_err(|_| self.late())?;
        let left = self.left();
        if left < Duration::from_millis(200) {
            return Err(self.late());
        }
        let number = self.count.fetch_add(1, Ordering::SeqCst);
        let name = format!("openseat-studio-q-{}-{number}.service", self.request);
        let mut properties = command::query(who, &name, argv, left);
        let (text, to_text) = std::io::pipe().map_err(failed)?;
        let (words, to_words) = std::io::pipe().map_err(failed)?;
        for (name, end) in [
            ("StandardOutputFileDescriptor", to_text),
            ("StandardErrorFileDescriptor", to_words),
        ] {
            properties.push((name, Value::Fd(Fd::from(std::os::fd::OwnedFd::from(end)))));
        }
        let mut text = Pipe::new(text, MOST).map_err(failed)?;
        let mut words = Pipe::new(words, self.most_words).map_err(failed)?;
        let started = self.host.bus.start(&name, &properties).await;
        drop(properties);
        started.map_err(|e| e.into_error(self.call.code))?;
        let status = self.wait(&name, &mut text, &mut words).await;
        // The unit stays until it is told to go, for its status.
        self.host
            .discard(&name, Instant::now() + Duration::from_secs(2))
            .await;
        Ok(Output {
            status: status?,
            text: text.read,
            words: words.read,
            cut: text.cut,
            words_cut: words.cut,
        })
    }

    async fn wait(&self, name: &str, text: &mut Pipe, words: &mut Pipe) -> Result<Option<i32>> {
        loop {
            // The end of the program closes both pipes, so systemd is asked
            // rarely before that: its answers are long.
            let limit = self.call.deadline.min(Instant::now() + POLL * 10);
            tokio::join!(text.fill(limit), words.fill(limit));
            tokio::time::sleep(POLL.min(self.left())).await;
            // Nobody reads the rest, so the program would wait for ever.
            if text.cut || words.cut {
                return Ok(None);
            }
            let unit = self.host.bus.unit(name).await;
            let unit = unit.map_err(|e| e.into_error(self.call.code))?;
            let Some(unit) = unit else {
                return Err(self.late());
            };
            if unit.phase() == Phase::Ended {
                text.drain();
                words.drain();
                let (status, signal) = unit.ended();
                if let Some(status) = status
                    && let Some(step) = super::super::bus::setup_failure(status)
                {
                    tracing::error!(status, step, "podman was not run");
                    return Err(
                        Error::new(self.call.code, format!("Podman was not run: {step}."))
                            .with("exit_status", status),
                    );
                }
                if signal.is_some() && self.left().is_zero() {
                    return Err(self.late());
                }
                return Ok(status);
            }
            if self.left().is_zero() {
                return Err(self.late());
            }
        }
    }

    /// One command that has to succeed, with an answer in JSON.
    pub async fn json<T: DeserializeOwned>(&self, who: &PosixIdentity, args: &[&str]) -> Result<T> {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        let answer = self.podman(who, &args).await?;
        if answer.status != Some(0) || answer.cut {
            return Err(self.refused(&args[0], &answer));
        }
        serde_json::from_slice(&answer.text).map_err(|e| {
            tracing::error!(error = %e, question = args[0], "an answer of podman cannot be read");
            self.refused(&args[0], &answer)
        })
    }

    pub fn refused(&self, question: &str, answer: &Output) -> Error {
        let said = answer.said();
        tracing::error!(question, said, status = ?answer.status, "podman did not answer");
        Error::new(self.call.code, "Podman did not answer the helper.")
            .with("question", question)
            .with("exit_status", answer.status)
            .with("podman", said)
    }

    /// Every container of a person with a name of the Studio.
    pub async fn records(&self, who: &PosixIdentity) -> Result<Vec<Record>> {
        let form = format!("--format={}", record_form());
        let args = ["ps", "--all", "--external", "--no-trunc", &form].map(String::from);
        let answer = self.podman(who, &args).await?;
        if answer.status != Some(0) || answer.cut {
            return Err(self.refused("ps", &answer));
        }
        read_records(&answer.text).map_err(|e| {
            tracing::error!(error = %e, "an answer of podman cannot be read");
            self.refused("ps", &answer)
        })
    }

    pub async fn info(&self, who: &PosixIdentity) -> Result<Info> {
        self.json(who, &["info", "--format", "json"]).await
    }

    pub async fn inspect(&self, who: &PosixIdentity, id: &str) -> Result<Inspected> {
        let form = format!("--format={}", inspected_form());
        let found: Inspected = self.json(who, &["container", "inspect", &form, id]).await?;
        Some(found)
            .filter(|c| c.id == id)
            .ok_or_else(|| Error::new(self.call.code, "Podman does not know the container."))
    }
}

/// What begins the name of every container of a session.
const OURS: &str = "openseat-studio-s-";

/// The words of a template of Podman for one text, cut to its bound.
fn short(what: &str) -> String {
    [
        "{{json (printf \"%.",
        &MOST_OF_ONE.to_string(),
        "s\" ",
        what,
        ")}}",
    ]
    .concat()
}

/// The labels of the Studio out of all that a container has. An image can
/// have labels of any size.
fn labels_form(of: &str) -> String {
    let labels = [
        names::LABEL_MANAGED_BY,
        names::LABEL_INSTALLATION,
        names::LABEL_SESSION,
        names::LABEL_GENERATION,
        names::LABEL_START_MARK,
        names::LABEL_BACKEND,
    ];
    let labels = labels.map(|l| {
        let value = short(&format!("(index {of} \"{l}\")"));
        format!("\"{l}\":{value}")
    });
    labels.join(",")
}

/// A line of `podman ps` for each container with a name of the Studio, and
/// an empty one for any other.
fn record_form() -> String {
    let form = r#"{{if eq (printf "%.LENs" .Names) "OURS"}}{"Id":{{json .ID}},"Name":NAME,"State":{{json .State}},"ExitCode":{{json .ExitCode}},"Created":{{json .ListContainer.Created.Unix}},"ExitedAt":{{json .ExitedAt}},"Labels":{LABELS}}{{end}}"#;
    form.replace("LABELS", &labels_form(".ListContainer.Labels"))
        .replace("NAME", &short(".Names"))
        .replace("LEN", &OURS.len().to_string())
        .replace("OURS", OURS)
}

fn inspected_form() -> String {
    let form = r#"{"Id":{{json .ID}},"Name":NAME,"State":{"Status":{{json .State.Status}},"Pid":{{json .State.Pid}}},"Config":{"Labels":{LABELS}},"HostConfig":{"NetworkMode":MODE,"LogConfig":{"Type":DRIVER}}}"#;
    form.replace("LABELS", &labels_form(".Config.Labels"))
        .replace("NAME", &short(".Name"))
        .replace("MODE", &short("(print .HostConfig.NetworkMode)"))
        .replace("DRIVER", &short(".HostConfig.LogConfig.Type"))
}

fn read_records(text: &[u8]) -> serde_json::Result<Vec<Record>> {
    let lines = text.split(|b| *b == b'\n').filter(|line| !line.is_empty());
    lines.map(serde_json::from_slice).collect()
}

/// The reading end of an output, with a bound.
struct Pipe {
    from: Receiver,
    read: Vec<u8>,
    most: usize,
    cut: bool,
    closed: bool,
}

impl Pipe {
    fn new(from: std::io::PipeReader, most: usize) -> std::io::Result<Self> {
        Ok(Self {
            from: Receiver::from_owned_fd(from.into())?,
            read: Vec::new(),
            most,
            cut: false,
            closed: false,
        })
    }

    /// Reads until the end or until the time is over.
    async fn fill(&mut self, limit: Instant) {
        while !self.closed && !self.cut {
            let ready = tokio::time::timeout_at(limit.into(), self.from.readable()).await;
            if !matches!(ready, Ok(Ok(()))) {
                break;
            }
            self.drain();
        }
    }

    /// Reads what is there now.
    fn drain(&mut self) {
        let mut some = [0; 16 << 10];
        loop {
            match self.from.try_read(&mut some) {
                Ok(0) => {
                    self.closed = true;
                    return;
                }
                Ok(n) => {
                    let room = self.most - self.read.len();
                    self.read.extend_from_slice(&some[..n.min(room)]);
                    if n > room {
                        self.cut = true;
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    }
}

/// One line of `podman ps`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Record {
    pub id: String,
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub state: String,
    pub exit_code: i32,
    /// Seconds since 1970.
    pub created: i64,
    pub exited_at: i64,
}

impl Record {
    pub fn label(&self, name: &str) -> Option<&str> {
        let text = self.labels.get(name).map(String::as_str);
        // The template gives an empty text for a label that is not there.
        text.filter(|t| !t.is_empty())
    }

    pub fn is_ours(&self) -> bool {
        self.label(names::LABEL_MANAGED_BY) == Some("openseat-studio")
    }

    pub fn has_name(&self, name: &str) -> bool {
        self.name == name
    }

    /// The object of a container of ours.
    pub fn object(&self) -> Option<ObjectName> {
        names::object_of_container(&self.name)
    }

    pub fn created_at(&self) -> Option<Timestamp> {
        (self.created > 0).then(|| Timestamp::from_millis(self.created.saturating_mul(1000)))
    }

    /// The exit status, only where Podman saw the end.
    pub fn code(&self) -> Option<i32> {
        (self.state == "exited").then_some(self.exit_code)
    }
}

/// The part of `podman info` that a launch rests on.
#[derive(Clone, Debug, Deserialize)]
pub struct Info {
    pub host: InfoHost,
    pub store: Store,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InfoHost {
    pub security: Security,
    #[serde(default)]
    pub network_backend: String,
    #[serde(default)]
    pub id_mappings: Mappings,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Security {
    pub rootless: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Mappings {
    pub uidmap: Option<Vec<Mapping>>,
    pub gidmap: Option<Vec<Mapping>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub struct Mapping {
    pub host_id: u32,
    pub size: u32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Store {
    pub graph_root: String,
    pub run_root: String,
    pub graph_driver_name: String,
}

/// The part of `podman inspect` that a launch is compared with.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Inspected {
    pub id: String,
    pub name: String,
    pub state: State,
    pub config: Config,
    pub host_config: HostConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct State {
    pub status: String,
    #[serde(default)]
    pub pid: u32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Config {
    #[serde(default)]
    pub labels: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct HostConfig {
    pub network_mode: String,
    pub log_config: LogConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct LogConfig {
    pub r#type: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What Podman 4.9 wrote for the form of [`record_form`]: a container of
    /// ours, one of a name that is not ours, and one without a label.
    #[test]
    fn the_lines_of_podman_are_read() {
        let line = r#"{"Id":"58db","Name":"openseat-studio-s-aaaaaaaaaaaaaaaa-g1","State":"exited","ExitCode":3,"Created":1798725904,"ExitedAt":1798725905,"Labels":{"studio.openseat.eu/managed-by":"openseat-studio","studio.openseat.eu/start-mark":"a<b\"c\td","studio.openseat.eu/backend":""}}"#;
        let all = read_records(format!("{line}\n\n{line}\n").as_bytes()).unwrap();
        assert_eq!(all.len(), 2);
        let one = &all[0];
        assert!(one.is_ours());
        assert_eq!(one.object().unwrap().as_str(), "s-aaaaaaaaaaaaaaaa-g1");
        assert_eq!(one.code(), Some(3));
        assert_eq!(one.label(names::LABEL_START_MARK), Some("a<b\"c\td"));
        assert_eq!(one.label(names::LABEL_BACKEND), None);
        assert_eq!(one.label(names::LABEL_SESSION), None);
        assert!(read_records(b"{").is_err());
    }

    /// Every text that a person or an image chooses has a bound.
    #[test]
    fn a_question_asks_for_no_text_without_a_bound() {
        for form in [record_form(), inspected_form()] {
            assert!(form.contains(names::LABEL_START_MARK) && !form.contains("LABELS"));
            for part in form.split("{{json ").skip(1) {
                let bounded = part.starts_with("(printf \"%.200s\"");
                let known = [
                    ".ID",
                    ".State",
                    ".ExitCode",
                    ".ListContainer.Created",
                    ".ExitedAt",
                ];
                assert!(
                    bounded || known.iter().any(|k| part.starts_with(k)),
                    "{part}"
                );
            }
        }
    }
}
