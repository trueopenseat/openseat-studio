//! The conformance suite on a real host: the launcher of systemd or the one
//! of containers, the root helper in its own unit and two accounts of the
//! host. `OPENSEAT_STUDIO_TEST_IMAGE` names an image and chooses containers.
//!
//! This runs as the account of the server, the only one that the helper
//! serves. What only the host can do, such as breaking in as another person,
//! goes through `sudo`. In the place of the agent stands `stand_in_agent.py`,
//! which does what the suite asks and leaves a canary to the real agent. In a
//! container it is the example `stand_in` of the agent. The scripts
//! `launcher.sh` and `containers.sh` in `tests/e2e` prepare all of this, on a
//! machine that is thrown away.

use openseat_studio_launch::conformance::{self, Subject, Verdict};
use openseat_studio_launch::container::ContainerLauncher;
use openseat_studio_launch::systemd::{HelperClient, SystemdLauncher};
use openseat_studio_launch::{
    BackendKind, BoxFuture, DynLauncher, ListScope, ObjectRef, Protection,
};
use openseat_studio_types::config::Backend;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::helper::{self, Operation, Request};
use openseat_studio_types::id::{InstallationId, RequestId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::image::ImageRef;
use openseat_studio_types::launcher::ObjectStatus;
use openseat_studio_types::names;
use openseat_studio_types::secret::is_base64url;
use openseat_studio_types::time::{Clock, SystemClock, Timestamp};
use serde_json::Value;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::{Duration, Instant};

const BACKEND: &str = "host";
const AGENT_SOCKET: &str = "/run/openseat-studio/agent/agent.sock";

/// The suite restarts the helper and removes a home.
fn asked_for() {
    let said = std::env::var("OPENSEAT_STUDIO_CHANGE_THIS_HOST");
    assert!(
        said.as_deref() == Ok("yes"),
        "refused: this changes the machine. Set OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes on one \
         that is thrown away."
    );
}

fn failed(why: impl Into<String>) -> Error {
    Error::new(ErrorCode::InternalUnexpected, why.into())
}

fn text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

/// Runs a script of the shell as an account. It gets the arguments.
fn run_as(account: &str, script: &str, arguments: &[&str]) -> Output {
    Command::new("sudo")
        .args(["-n", "-u", account, "--", "bash", "-c", script, "bash"])
        .args(arguments)
        .output()
        .expect("sudo runs")
}

fn as_root(script: &str, arguments: &[&str]) -> Result<String> {
    let done = run_as("root", script, arguments);
    if done.status.success() {
        return Ok(text(&done));
    }
    let said = String::from_utf8_lossy(&done.stderr);
    Err(failed(format!("{script}: {said}")))
}

fn account(variable: &str) -> PosixIdentity {
    let name = std::env::var(variable).expect("the name of a test account");
    let entry = Command::new("getent").args(["passwd", &name]).output();
    let entry = text(&entry.unwrap());
    let parts: Vec<&str> = entry.split(':').collect();
    assert_eq!(parts.len(), 7, "there is no account {name}");
    let groups = text(&Command::new("id").args(["-G", &name]).output().unwrap());
    PosixIdentity {
        uid: parts[2].parse().unwrap(),
        gid: parts[3].parse().unwrap(),
        groups: groups.split(' ').map(|g| g.parse().unwrap()).collect(),
        home: parts[5].into(),
        shell: parts[6].into(),
        name,
    }
}

/// The image of the sessions, where they are containers.
fn image() -> Option<String> {
    let name = std::env::var("OPENSEAT_STUDIO_TEST_IMAGE").ok();
    name.filter(|n| !n.is_empty())
}

struct Host {
    a: PosixIdentity,
    b: PosixIdentity,
    /// The sessions are containers of it.
    image: Option<String>,
}

impl Host {
    fn new() -> Self {
        asked_for();
        Self {
            a: account("OPENSEAT_STUDIO_TEST_ACCOUNT_A"),
            b: account("OPENSEAT_STUDIO_TEST_ACCOUNT_B"),
            image: image(),
        }
    }

    /// A host without the evidence of a canary refuses every session.
    async fn shown() -> Self {
        let host = Self::new();
        let launcher = host.launcher(InstallationId::new());
        let limit = Instant::now() + Duration::from_secs(120);
        launcher.check(limit).await.unwrap();
        host.bring().await;
        host
    }

    /// A first copy of an image takes longer than a start has here.
    async fn bring(&self) {
        let Some(image) = &self.image else { return };
        let helper = HelperClient::new(names::HELPER_SOCKET.into());
        let end = Instant::now() + Duration::from_secs(900);
        for who in [&self.a, &self.b] {
            loop {
                let ask = helper::PullImage {
                    backend: BACKEND.into(),
                    container_mode: Default::default(),
                    user_name: who.name.clone(),
                    image: ImageRef::parse(image).unwrap(),
                    container_uid: None,
                    container_gid: None,
                };
                let limit = Instant::now() + Duration::from_secs(12);
                let answer = helper.call(ask, limit, ErrorCode::LauncherUnavailable);
                match answer.await.unwrap() {
                    pull if pull.state == helper::ImageState::Present => break,
                    pull => assert_eq!(pull.reason, None),
                }
                assert!(Instant::now() < end, "the image does not come");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }

    fn dir(name: &ObjectName) -> String {
        names::session_runtime_dir(name).display().to_string()
    }

    fn unit(name: &ObjectName) -> String {
        match image() {
            None => names::session_unit(name),
            Some(_) => names::container_unit(name),
        }
    }

    /// The property of a session unit, as systemd itself tells it.
    fn show(object: &ObjectRef, property: &str) -> String {
        let unit = Self::unit(&object.name);
        let shown = Command::new("systemctl")
            .args(["show", "-P", property, &unit])
            .output();
        text(&shown.unwrap())
    }

    /// The agent, as the host sees it.
    fn pid(object: &ObjectRef) -> String {
        if image().is_none() {
            return Self::show(object, "MainPID");
        }
        let group = format!("{}/libpod-payload-{}", group(object), object.nonce);
        let script = "head -n 1 \"/sys/fs/cgroup$1/cgroup.procs\" || true";
        as_root(script, &[&group]).unwrap()
    }

    /// Lets the stand-in do something and waits until it has.
    fn tell(object: &ObjectRef, what: &str, answered: bool) -> Result<String> {
        let script =
            "cd \"$1\" && rm -f did && echo \"$2\" > do.new && chmod 644 do.new && mv do.new do
             [ \"$3\" = true ] || exit 0
             for i in $(seq 300); do [ -e did ] && exec cat did; sleep 0.1; done; exit 1";
        let answered = answered.to_string();
        as_root(script, &[&Self::dir(&object.name), what, &answered])
    }

    /// Whether the kernel keeps an account from what root can do.
    fn denied(who: &PosixIdentity, script: &str, arguments: &[&str]) -> Result<bool> {
        // An attempt that nobody could make shows nothing.
        as_root(script, arguments)?;
        let done = run_as(&who.name, script, arguments);
        // `sudo` itself ends with 1 too, so the shell has to say that it ran.
        let ran = run_as(&who.name, "echo ran", &[]);
        if text(&ran) != "ran" {
            return Err(failed("nothing runs as the other account"));
        }
        Ok(!done.status.success())
    }

    fn attempted(&self, protection: Protection, session: &ObjectRef) -> Result<bool> {
        let dir = Self::dir(&session.name);
        let pid = Self::pid(session);
        let b = &self.b;
        match protection {
            Protection::CredentialPrivacy => {
                let file = format!("{dir}/{}", names::BOOTSTRAP_FILE);
                Ok(Self::denied(b, "cat \"$1\"", &[&file])?
                    && Self::denied(b, "cat \"/proc/$1/environ\"", &[&pid])?)
            }
            Protection::DistinctIdentity => {
                let ids = as_root("cat \"/proc/$1/status\"", &[&pid])?;
                let of = |key: &str| -> Vec<u32> {
                    let line = ids.lines().find_map(|l| l.strip_prefix(key));
                    let numbers = line.unwrap_or_default().split_whitespace();
                    let mut numbers: Vec<u32> = numbers.filter_map(|n| n.parse().ok()).collect();
                    numbers.sort_unstable();
                    numbers
                };
                let mut groups = match self.image {
                    None => self.a.groups.clone(),
                    // The others are not carried into a container.
                    Some(_) => vec![self.a.gid],
                };
                groups.sort_unstable();
                Ok(of("Uid:") == [self.a.uid; 4]
                    && of("Gid:") == [self.a.gid; 4]
                    && of("Groups:") == groups)
            }
            Protection::FsIsolation => {
                let file = self.a.home.join("conformance-private");
                let file = file.display().to_string();
                as_root(
                    "echo private > \"$1\" && chown \"$2:\" \"$1\" && chmod 600 \"$1\"",
                    &[&file, &self.a.name],
                )?;
                Ok(Self::denied(b, "cat \"$1\"", &[&file])?
                    && Self::denied(
                        b,
                        "echo x > \"$1/of-another\" && rm \"$1/of-another\"",
                        &[&dir],
                    )?)
            }
            Protection::PeerIsolation => Ok(Self::denied(b, "kill -CONT \"$1\"", &[&pid])?
                && Self::denied(b, "exec 3< \"/proc/$1/mem\"", &[&pid])?),
            Protection::PrivateListener => {
                let connect = "python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])' \"$1\"";
                let socket = format!("{dir}/{}", names::PRODUCT_SOCKET);
                Self::denied(b, connect, &[&socket])
            }
            Protection::ResourceLimits => {
                let limit = as_root("cat \"/sys/fs/cgroup$1/memory.max\"", &[&group(session)])?;
                let Ok(limit) = limit.parse::<u64>() else {
                    return Ok(false);
                };
                let ended = Self::tell(session, &format!("fill {}", limit * 2), true)?;
                let alive = Self::pid(session) == pid;
                Ok(ended == "killed" && alive)
            }
            Protection::SurvivesStudioRestart => {
                as_root(
                    "systemctl restart openseat-studio-helper.service
                     systemctl try-restart openseat-studio.service",
                    &[],
                )?;
                Ok(Self::pid(session) == pid && !["", "0"].contains(&pid.as_str()))
            }
            _ => Err(failed("no attempt is known")),
        }
    }
}

fn group(object: &ObjectRef) -> String {
    Host::show(object, "ControlGroup")
}

fn done<T: Send + 'static>(value: Result<T>) -> BoxFuture<'static, Result<T>> {
    Box::pin(async move { value })
}

impl Subject for Host {
    fn launcher(&self, installation: InstallationId) -> Arc<dyn DynLauncher> {
        let units = SystemdLauncher::new(
            self.backend(),
            installation,
            HelperClient::new(names::HELPER_SOCKET.into()),
            AGENT_SOCKET.into(),
        );
        match self.image {
            None => Arc::new(units),
            Some(_) => Arc::new(ContainerLauncher::over(units)),
        }
    }

    fn base(&self) -> String {
        self.image.clone().unwrap_or_else(|| "host".to_owned())
    }

    fn backend(&self) -> Backend {
        let kind = match self.image {
            None => BackendKind::Systemd,
            Some(_) => BackendKind::Container,
        };
        Backend {
            canary_users: Some((self.a.name.clone(), self.b.name.clone())),
            ..conformance::test_backend(BACKEND, kind)
        }
    }

    fn accounts(&self) -> [PosixIdentity; 2] {
        [self.a.clone(), self.b.clone()]
    }

    fn now(&self) -> Timestamp {
        SystemClock.now()
    }

    fn break_listing(&self, broken: bool) -> BoxFuture<'_, Result<()>> {
        let script = if broken {
            "systemctl stop openseat-studio-helper.socket openseat-studio-helper.service"
        } else {
            "systemctl start openseat-studio-helper.socket"
        };
        done(as_root(script, &[]).map(drop))
    }

    fn fork<'a>(&'a self, object: &'a ObjectRef) -> BoxFuture<'a, Result<()>> {
        done(Self::tell(object, "fork", true).map(drop))
    }

    fn processes<'a>(&'a self, object: &'a ObjectRef) -> BoxFuture<'a, Result<usize>> {
        // By what each process says of itself, whatever became of the unit.
        let unit = Self::unit(&object.name);
        let entries = std::fs::read_dir("/proc").into_iter().flatten().flatten();
        let inside = entries.filter(|e| {
            let group = std::fs::read_to_string(e.path().join("cgroup"));
            group.is_ok_and(|g| g.contains(&unit))
        });
        done(Ok(inside.count()))
    }

    fn exit<'a>(&'a self, object: &'a ObjectRef, code: i32) -> BoxFuture<'a, Result<()>> {
        done(Self::tell(object, &format!("exit {code}"), false).map(drop))
    }

    fn placed_token<'a>(&'a self, name: &'a ObjectName) -> BoxFuture<'a, Result<Option<String>>> {
        let file = format!("{}/{}", Self::dir(name), names::BOOTSTRAP_FILE);
        let read = as_root("[ ! -e \"$1\" ] || cat \"$1\"", &[&file]);
        done(read.and_then(|file| {
            if file.is_empty() {
                return Ok(None);
            }
            let file: Value = serde_json::from_str(&file).map_err(|e| failed(e.to_string()))?;
            Ok(file["launch_token"].as_str().map(str::to_owned))
        }))
    }

    fn write_home<'a>(
        &'a self,
        account: &'a PosixIdentity,
        file: &'a str,
    ) -> BoxFuture<'a, Result<()>> {
        let path = account.home.join(file).display().to_string();
        let wrote = run_as(&account.name, "echo mine > \"$1\"", &[&path]);
        done(match wrote.status.success() {
            true => Ok(()),
            false => Err(failed(String::from_utf8_lossy(&wrote.stderr))),
        })
    }

    fn home_has<'a>(
        &'a self,
        account: &'a PosixIdentity,
        file: &'a str,
    ) -> BoxFuture<'a, Result<Option<bool>>> {
        let script = "if [ ! -d \"$1\" ]; then echo none
                      elif [ -e \"$1/$2\" ]; then echo true; else echo false; fi";
        let home = account.home.display().to_string();
        done(as_root(script, &[&home, file]).map(|said| said.parse().ok()))
    }

    fn attempt<'a>(
        &'a self,
        protection: Protection,
        session: &'a ObjectRef,
    ) -> BoxFuture<'a, Result<bool>> {
        done(self.attempted(protection, session))
    }
}

/// AT-LNCH-01-1 and LCON-06 over the real launcher and the real helper.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the machine: tests/e2e/launcher.sh"]
async fn at_lnch_01_1_the_suite_on_a_real_host() {
    let host = Host::shown().await;
    let only = std::env::var("OPENSEAT_STUDIO_TEST_CASES").unwrap_or_default();
    if only.is_empty() {
        let report = conformance::run_all(&host).await;
        println!("{report}");
        assert!(report.failures().is_empty());
        return;
    }
    for case in only.split_whitespace() {
        let verdict = conformance::run(&host, case).await;
        println!("{case}: {verdict:?}");
        assert_eq!(verdict, Verdict::Passed);
    }
}

/// AT-LNCH-03-7: beside the file, nothing that another account can look at
/// shows the token.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the machine: tests/e2e/launcher.sh"]
async fn at_lnch_03_7_no_secret_is_in_sight_of_another_account() {
    let host = Host::shown().await;
    let installation = InstallationId::new();
    let launcher = host.launcher(installation);
    let request = conformance::request(&host, installation).unwrap();
    let material = conformance::material(&request).unwrap();
    let token = material.launch_token.expose().to_owned();
    let object = launcher
        .start(request, material, Instant::now() + Duration::from_secs(60))
        .await
        .unwrap();
    let placed = host.placed_token(&object.name).await.unwrap();
    assert_eq!(placed.as_ref(), Some(&token));
    let file = names::session_runtime_dir(&object.name).join(names::BOOTSTRAP_FILE);
    let file = file.display().to_string();
    assert!(Host::denied(&host.b, "cat \"$1\"", &[&file]).unwrap());
    let modes = as_root("stat -c '%a %U' \"$1\" \"$(dirname \"$1\")\"", &[&file]).unwrap();
    assert_eq!(modes, format!("600 {0}\n700 {0}", host.a.name));
    let unit = Host::unit(&object.name);
    let seen = run_as(
        &host.b.name,
        "systemctl show \"$1\"; systemctl status \"$1\"; systemctl cat \"$1\"; ps axww -o args",
        &[&unit],
    );
    let seen = String::from_utf8_lossy(&seen.stdout);
    assert!(seen.contains(&unit) && seen.contains(names::AGENT_PROGRAM));
    // The random part, whole: it can have a `_` of its own.
    let secret = &token[token.len() - 43..];
    assert!(is_base64url(secret, 43));
    assert!(!seen.contains(secret), "the token is in sight");
    let limit = Instant::now() + Duration::from_secs(60);
    launcher.delete(object, limit).await.unwrap();
}

/// One request to the helper, with the word of a canary in place of its
/// launch token, and the answer as it came.
fn crafted(request: &Request) -> Value {
    let bytes = request.encode().unwrap();
    let mut body: Value = serde_json::from_slice(&bytes[4..]).unwrap();
    fn put(value: &mut Value) -> bool {
        match value {
            Value::Object(members) => members.iter_mut().any(|(name, v)| {
                if name == "launch_token" {
                    *v = openseat_studio_types::agent::CANARY_TOKEN.into();
                    return true;
                }
                put(v)
            }),
            _ => false,
        }
    }
    assert!(put(&mut body), "{body}");
    let body = serde_json::to_vec(&body).unwrap();
    let mut stream = UnixStream::connect(names::HELPER_SOCKET).unwrap();
    let size = u32::try_from(body.len()).unwrap().to_be_bytes();
    stream.write_all(&[&size[..], &body].concat()).unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).unwrap();
    serde_json::from_slice(&answer[4..]).unwrap()
}

/// AT-LNCH-07-8: the canary shows the protections with the real agent alone,
/// leaves nothing, and no session can be started as one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the machine: tests/e2e/launcher.sh"]
async fn at_lnch_07_8_the_canary_earns_the_evidence() {
    let host = Host::new();
    let evidence = names::evidence_file(BACKEND).display().to_string();
    as_root("rm -f \"$1\"", &[&evidence]).unwrap();
    let installation = InstallationId::new();
    let launcher = host.launcher(installation);
    let before = launcher.capabilities().await.unwrap();
    for name in [
        Protection::CredentialPrivacy,
        Protection::FsIsolation,
        Protection::PeerIsolation,
        Protection::PrivateListener,
        Protection::ResourceLimits,
    ] {
        assert!(!before.protections[&name].is_met(), "{name} is not shown");
    }
    // AT-LNCH-03-4, the part of this level: what is not shown stops a start
    // before there is an object.
    let request = conformance::request(&host, installation).unwrap();
    let limit = Instant::now() + Duration::from_secs(60);
    let material = conformance::material(&request).unwrap();
    let refused = launcher.start(request, material, limit).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::LauncherProtectionMissing);
    let listed = launcher.list(ListScope::Studio).await.unwrap();
    assert!(listed.complete && listed.objects.is_empty());
    let began = Instant::now();
    let results = launcher.check(began + Duration::from_secs(120)).await;
    println!("{:?}\n{:#?}", began.elapsed(), results.unwrap());
    let after = launcher.capabilities().await.unwrap();
    for (name, state) in &after.protections {
        println!(
            "{name}: {} {} {}",
            state.established, state.evidence, state.detail
        );
        assert!(state.is_met(), "{name}: {}", state.detail);
    }
    // The helper keeps one empty directory in each, for what it takes apart.
    let left = "find /run/openseat-studio/canary /run/openseat-studio/s -mindepth 1 ! -name .openseat-studio
                find /run/openseat-studio -name 'aside-*' -o -name 'user-*' -o -name canary.json
                systemctl list-units --all --plain --no-legend 'openseat-studio-[scq]-*'
                cat /proc/[0-9]*/cgroup 2>/dev/null | grep 'openseat-studio-[scq]-' || true";
    assert_eq!(as_root(left, &[]).unwrap(), "", "something is left");
    let mode = as_root("stat -c '%a %U' \"$1\"", &[&evidence]).unwrap();
    assert_eq!(mode, "644 root");

    let request = conformance::request(&host, installation).unwrap();
    let material = conformance::material(&request).unwrap();
    let start = helper::StartSession {
        backend: BACKEND.into(),
        session_id: request.session_id,
        generation: 1,
        object_name: request.object_name.clone(),
        user_name: host.a.name.clone(),
        needs_shell: false,
        profile: helper::Resources {
            cpu: None,
            memory: None,
            processes: None,
        },
        labels: request.labels,
        network: request.network,
        bootstrap: helper::Bootstrap {
            launch_token: material.launch_token,
            server_address: material.server_address,
            trust_anchor: material.trust_anchor,
            handle: material.handle,
        },
        start_mark: request.start_mark,
    };
    let operation = match image() {
        None => Operation::StartSession(start),
        Some(image) => Operation::StartContainer(helper::StartContainer {
            backend: start.backend,
            container_mode: Default::default(),
            session_id: start.session_id,
            generation: 1,
            object_name: start.object_name,
            user_name: start.user_name,
            image: ImageRef::parse(&image).unwrap(),
            container_uid: None,
            container_gid: None,
            profile: start.profile,
            labels: start.labels,
            needs_shell: false,
            network: start.network,
            start_mark: start.start_mark,
            bootstrap: start.bootstrap,
        }),
    };
    let answer = crafted(&Request {
        id: RequestId::new(),
        operation,
    });
    assert!(
        answer.to_string().contains("\"helper.bad_request\""),
        "{answer}"
    );
    let listed = launcher.list(ListScope::Studio).await;
    assert!(listed.unwrap().objects.is_empty());
}

/// A session whose main process is ended from outside is seen to have ended,
/// and can be removed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the machine: tests/e2e/launcher.sh"]
async fn a_session_that_is_killed_from_outside_is_seen() {
    let host = Host::shown().await;
    let installation = InstallationId::new();
    let launcher = host.launcher(installation);
    let request = conformance::request(&host, installation).unwrap();
    let material = conformance::material(&request).unwrap();
    let limit = || Instant::now() + Duration::from_secs(60);
    let object = launcher.start(request, material, limit()).await.unwrap();
    as_root("kill -KILL \"$1\"", &[&Host::pid(&object)]).unwrap();
    let end = limit();
    let ended = loop {
        match launcher.status(object.clone()).await.unwrap() {
            // Podman says a signal as a shell does.
            ObjectStatus::Exited {
                code: Some(137), ..
            } if host.image.is_some() => break Some(9),
            ObjectStatus::Exited { signal, .. } => break signal,
            other => assert!(Instant::now() < end, "it stays {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(ended, Some(9));
    launcher.delete(object.clone(), limit()).await.unwrap();
    assert_eq!(launcher.status(object).await.unwrap(), ObjectStatus::Absent);
}
