//! What is installed on this host (STYP-02).
//!
//! A product counts as installed where every session can reach it, so it is
//! looked for in the fixed search path of a session, by the account of the
//! Studio. Each command runs in an environment of its own with an empty home:
//! code-server writes a file into the home even for its version, and never
//! ends where it cannot.

use openseat_studio_types::id::RequestId;
use openseat_studio_types::session_type::{Definition, range_holds, version_in};
use rustix::process::{Pid, Signal, kill_process_group};
use std::collections::HashMap;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::watch;
use tokio::time::timeout;

/// The search path of every session (SYSD-01).
pub const SEARCH_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The time for all commands of one type, and for a start to wait for them.
const DEADLINE: Duration = Duration::from_secs(10);
/// The time for those of Pluto.jl, which load the whole package.
const SLOW_DEADLINE: Duration = Duration::from_secs(120);

fn deadline(definition: &Definition) -> Duration {
    if definition.name == "pluto" {
        SLOW_DEADLINE
    } else {
        DEADLINE
    }
}

/// How much of the output of a command is read.
const MAX_OUTPUT: u64 = 64 * 1024;

/// What was found of the products of one type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Installed {
    /// All of them in range, with their versions.
    Ready(Vec<(String, String)>),
    /// This one is not there.
    Missing(String),
    /// This one has another version.
    OutOfRange {
        /// The product.
        product: String,
        /// The versions that may run.
        range: String,
        /// The version that is there.
        found: String,
    },
    /// The command of this one failed or named no version.
    Failed(String, &'static str),
    /// No answer yet. It is never taken for an installed product.
    Unanswered,
}

impl Installed {
    /// Whether the type can run, or the reason why not.
    pub fn verdict(&self, definition: &Definition) -> Result<(), String> {
        match self {
            Self::Ready(_) => Ok(()),
            Self::Missing(product) => Err(format!(
                "{product} is not installed; it needs a version in {}",
                range_of(definition, product)
            )),
            Self::OutOfRange {
                product,
                range,
                found,
            } => Err(format!("{product} has the version {found}, not {range}")),
            Self::Failed(product, why) => Err(format!(
                "the version of {product} {why}; it needs one in {}",
                range_of(definition, product)
            )),
            Self::Unanswered => Err(format!(
                "the version of {} is still being read",
                definition.product
            )),
        }
    }

    /// The product that the answer is about.
    #[must_use]
    pub fn product<'a>(&'a self, definition: &'a Definition) -> &'a str {
        match self {
            Self::Missing(product) | Self::Failed(product, _) => product,
            Self::OutOfRange { product, .. } => product,
            Self::Ready(_) | Self::Unanswered => &definition.product,
        }
    }

    /// Whether the answer holds until a file changes. A command that failed
    /// or did not answer may do better at the next start.
    const fn is_kept(&self) -> bool {
        matches!(self, Self::Ready(_) | Self::OutOfRange { .. })
    }
}

fn range_of<'d>(definition: &'d Definition, product: &str) -> &'d str {
    let component = definition.components.iter().find(|c| c.product == product);
    component.map_or(&definition.version.range, |c| &c.range)
}

/// A program and what tells that it was replaced.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Program {
    path: PathBuf,
    size: u64,
    changed: Option<SystemTime>,
}

impl Program {
    fn at(path: PathBuf) -> std::io::Result<Self> {
        let facts = std::fs::metadata(&path)?;
        Ok(Self {
            path,
            size: facts.len(),
            changed: facts.modified().ok(),
        })
    }
}

/// The lists of the packages that Julia has for the whole host. They change
/// with Pluto.jl, and the program does not.
fn manifests(julia: &Path) -> Vec<PathBuf> {
    let program = julia.canonicalize().unwrap_or_default();
    let root = program.ancestors().nth(2).unwrap_or(Path::new("/"));
    let mut found: Vec<PathBuf> = ["local/share", "share"]
        .iter()
        .flat_map(|share| std::fs::read_dir(root.join(share).join("julia/environments")))
        .flatten()
        .flat_map(|version| std::fs::read_dir(version.ok()?.path()).ok())
        .flatten()
        .filter_map(|file| Some(file.ok()?.path()))
        .filter(|file| file.extension().is_some_and(|e| e == "toml"))
        .collect();
    found.sort();
    found
}

struct Kept {
    programs: Vec<Program>,
    answer: watch::Receiver<Option<Installed>>,
}

/// The products of a host, with the answers that are kept.
pub struct Products {
    path: String,
    kept: Mutex<HashMap<String, Kept>>,
    #[cfg(any(test, feature = "test-support"))]
    assumed: std::sync::atomic::AtomicBool,
}

impl Products {
    /// The products that the sessions of this host can reach.
    #[must_use]
    pub fn of_this_host() -> Self {
        Self::in_path(SEARCH_PATH)
    }

    /// The products of a search path.
    #[must_use]
    pub fn in_path(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            kept: Mutex::default(),
            #[cfg(any(test, feature = "test-support"))]
            assumed: false.into(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn assume_installed(&self) {
        self.assumed
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn assumption(&self, definition: &Definition) -> Option<Installed> {
        self.assumed
            .load(std::sync::atomic::Ordering::Relaxed)
            .then(|| {
                let version = definition.version.pinned.clone();
                Installed::Ready(vec![(definition.product.clone(), version)])
            })
    }

    #[cfg(not(any(test, feature = "test-support")))]
    #[allow(clippy::unused_self)]
    const fn assumption(&self, _: &Definition) -> Option<Installed> {
        None
    }

    /// What is installed for a type. It waits for at most ten seconds. The
    /// commands go on without the caller, and everybody who asks meanwhile
    /// waits for the same ones.
    pub async fn ask(&self, definition: &Definition) -> Installed {
        self.ask_for(definition, DEADLINE).await
    }

    /// The same for a caller that has the time to wait for a slow product.
    pub async fn ask_patiently(&self, definition: &Definition) -> Installed {
        self.ask_for(definition, deadline(definition)).await
    }

    async fn ask_for(&self, definition: &Definition, wait: Duration) -> Installed {
        if let Some(answer) = self.assumption(definition) {
            return answer;
        }
        let programs = match self.programs(definition) {
            Ok(programs) => programs,
            Err(product) => {
                self.lock().remove(&definition.name);
                return Installed::Missing(product);
            }
        };
        let mut answer = self.answer(definition, programs);
        let waited = timeout(wait, answer.wait_for(Option::is_some)).await;
        match waited {
            Ok(Ok(found)) => found.clone().unwrap_or(Installed::Unanswered),
            _ => Installed::Unanswered,
        }
    }

    /// The last answer, for a list that waits for nothing.
    #[must_use]
    pub fn last(&self, definition: &Definition) -> Option<Installed> {
        if let Some(answer) = self.assumption(definition) {
            return Some(answer);
        }
        let programs = match self.programs(definition) {
            Ok(programs) => programs,
            Err(product) => return Some(Installed::Missing(product)),
        };
        let kept = self.lock();
        let kept = kept.get(&definition.name)?;
        if kept.programs != programs {
            return None;
        }
        let answer = kept.answer.borrow().clone();
        answer.filter(|a| *a != Installed::Unanswered)
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Kept>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The kept or running answer for these files, or a new one.
    fn answer(
        &self,
        definition: &Definition,
        programs: Vec<Program>,
    ) -> watch::Receiver<Option<Installed>> {
        let mut kept = self.lock();
        if let Some(entry) = kept.get(&definition.name)
            && entry.programs == programs
        {
            let usable = match &*entry.answer.borrow() {
                Some(answer) => answer.is_kept(),
                None => entry.answer.has_changed().is_ok(),
            };
            if usable {
                return entry.answer.clone();
            }
        }
        let (sender, answer) = watch::channel(None);
        let (path, task) = (self.path.clone(), definition.clone());
        tokio::spawn(async move {
            let found = timeout(deadline(&task), read_all(&path, &task)).await;
            sender.send_replace(Some(found.unwrap_or(Installed::Unanswered)));
        });
        kept.insert(
            definition.name.clone(),
            Kept {
                programs,
                answer: answer.clone(),
            },
        );
        answer
    }

    /// The programs of a type, or the first product that has none.
    fn programs(&self, definition: &Definition) -> Result<Vec<Program>, String> {
        let mut programs = Vec::new();
        for (product, command) in commands(definition) {
            let program = find(&self.path, &command[0]).and_then(|path| Program::at(path).ok());
            programs.push(program.ok_or(product)?);
        }
        if definition.name == "pluto" {
            let manifests = manifests(&programs[0].path);
            programs.extend(manifests.into_iter().filter_map(|m| Program::at(m).ok()));
        }
        Ok(programs)
    }
}

/// The commands of a type with the product that each is about.
fn commands(definition: &Definition) -> Vec<(&str, &[String])> {
    let install = &definition.install;
    let mut out: Vec<(&str, &[String])> = vec![
        (&definition.product, &install.presence),
        (&definition.product, &install.version),
    ];
    for component in &definition.components {
        if let Some(command) = &component.version_command {
            out.push((&component.product, command));
        }
    }
    out
}

/// Finds a program as a shell would.
fn find(path: &str, name: &str) -> Option<PathBuf> {
    let is_program = |p: &Path| {
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    path.split(':')
        .map(|dir| Path::new(dir).join(name))
        .find(|p| is_program(p))
}

async fn read_all(path: &str, definition: &Definition) -> Installed {
    let install = &definition.install;
    let output = match run(path, &install.version).await {
        Ok(output) => output,
        Err(why) => return Installed::Failed(definition.product.clone(), why),
    };
    if install.presence != install.version
        && let Err(why) = run(path, &install.presence).await
    {
        return Installed::Failed(definition.product.clone(), why);
    }
    let version = &definition.version;
    let mut found = Vec::new();
    match judge(
        &definition.product,
        &version.range,
        version.label.as_deref(),
        &output,
    ) {
        Ok(version) => found.push(version),
        Err(answer) => return answer,
    }
    for component in &definition.components {
        let own = match &component.version_command {
            Some(command) => match run(path, command).await {
                Ok(output) => Some(output),
                Err(why) => return Installed::Failed(component.product.clone(), why),
            },
            None => None,
        };
        match judge(
            &component.product,
            &component.range,
            component.label.as_deref(),
            own.as_deref().unwrap_or(&output),
        ) {
            Ok(version) => found.push(version),
            Err(answer) => return answer,
        }
    }
    Installed::Ready(found)
}

fn judge(
    product: &str,
    range: &str,
    label: Option<&str>,
    output: &str,
) -> Result<(String, String), Installed> {
    let Some(found) = version_in(output, label) else {
        return Err(Installed::Failed(product.to_owned(), "cannot be read"));
    };
    if range_holds(range, found) {
        return Ok((product.to_owned(), found.to_owned()));
    }
    Err(Installed::OutOfRange {
        product: product.to_owned(),
        range: range.to_owned(),
        // It is shown to people, so it is no more than a version.
        found: found.chars().take(40).collect(),
    })
}

/// An empty home that goes with the command.
struct Home(PathBuf);

impl Home {
    fn new() -> std::io::Result<Self> {
        let path = std::env::temp_dir().join(format!("openseat-studio-probe-{}", RequestId::new()));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            tracing::warn!("A temporary directory stays: {}.", error.kind());
        }
    }
}

/// Ends a command with everything that it started. It is told off once the
/// command has been waited for, because its number may then be another's.
struct Group(Option<Pid>);

impl Drop for Group {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            // It fails only where nothing is left.
            let _ = kill_process_group(pid, Signal::KILL);
        }
    }
}

/// The output of a command that succeeds: the standard output, then the
/// standard error.
async fn run(path: &str, command: &[String]) -> Result<String, &'static str> {
    let program = find(path, &command[0]).ok_or("cannot be read, because its program is gone")?;
    let home = Home::new().map_err(|_| "cannot be read, because no directory could be made")?;
    let mut child = Command::new(program)
        .args(&command[1..])
        .env_clear()
        .env("PATH", path)
        .env("HOME", &home.0)
        .current_dir(&home.0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| "cannot be read, because its program does not start")?;
    let pid = child.id().and_then(|id| i32::try_from(id).ok());
    let mut group = Group(pid.and_then(Pid::from_raw));
    let (out, err) = tokio::join!(read(child.stdout.take()), read(child.stderr.take()));
    let status = child.wait().await;
    group.0 = None;
    if !status.is_ok_and(|s| s.success()) {
        return Err("cannot be read, because the command for it failed");
    }
    Ok(format!("{out}\n{err}"))
}

/// Reads the first part and drops the rest, so that the command can end.
async fn read(from: Option<impl AsyncRead + Unpin>) -> String {
    let mut out = Vec::new();
    if let Some(mut from) = from {
        let _ = (&mut from).take(MAX_OUTPUT).read_to_end(&mut out).await;
        let _ = tokio::io::copy(&mut from, &mut tokio::io::sink()).await;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests;
