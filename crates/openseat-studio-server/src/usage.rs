//! What the sessions of this host use (OPS-01). Every session has a control
//! group, and the kernel writes there what it uses, for anybody to read. A
//! task reads them now and then, because the use of the processor is the
//! difference between two readings. Nothing of it is stored.

use openseat_studio_store::Store;
use openseat_studio_store::model::{Page, SessionFilter};
use openseat_studio_types::api::MAX_LIMIT;
use openseat_studio_types::error::Result;
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::id::UserId;
use openseat_studio_types::launcher::BackendKind;
use openseat_studio_types::names;
use openseat_studio_types::session::{Session, SessionState};
use openseat_studio_types::time::{Clock, Timestamp};
use openseat_studio_types::usage::{Reading, ResourceUse, STALE_AFTER, Unread, UseSummary};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// What the running sessions of a person use together, where `read` tells it
/// of one of them. The API and the command of the server host both ask here,
/// so that they give the same person in the same form.
pub async fn of_person(
    store: &dyn Store,
    owner: UserId,
    read: impl Fn(&Session) -> ResourceUse,
) -> Result<UseSummary> {
    let filter = SessionFilter {
        owner: Some(owner),
        states: vec![SessionState::Running],
        ..SessionFilter::default()
    };
    let mut running = Vec::new();
    let mut after = None;
    loop {
        let page = Page {
            after,
            limit: MAX_LIMIT,
        };
        let found = store.sessions(filter.clone(), page).await?;
        running.extend(found.iter().map(|s| (s.id, read(s))));
        if found.len() < MAX_LIMIT as usize {
            return Ok(UseSummary::of(&running));
        }
        after = found.last().map(|s| s.id);
    }
}

/// The slice of the sessions, below the slice that its name puts it in.
const SLICE: &str = "/sys/fs/cgroup/openseat.slice";
/// How often the sessions are read.
pub const SAMPLE_EVERY: Duration = Duration::from_secs(30);

/// The last readings of the sessions of this host.
pub struct Usage {
    groups: PathBuf,
    clock: Arc<dyn Clock>,
    samples: Mutex<HashMap<ObjectName, Sample>>,
}

#[derive(Clone, Copy)]
struct Sample {
    at: Timestamp,
    /// The same moment by the clock that never jumps.
    elapsed: Duration,
    /// All the processor time so far, in microseconds.
    cpu_time: Option<u64>,
    cpu: Option<u64>,
    memory: Option<u64>,
    processes: Option<u64>,
}

impl Usage {
    /// Reads the control groups of this host.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::below(Path::new(SLICE).join(names::SESSION_SLICE), clock)
    }

    /// Reads another directory, for a test.
    #[must_use]
    pub fn below(groups: PathBuf, clock: Arc<dyn Clock>) -> Self {
        Self {
            groups,
            clock,
            samples: Mutex::default(),
        }
    }

    /// Reads now and then, for as long as it is polled.
    pub async fn run(self: Arc<Self>) {
        loop {
            let usage = self.clone();
            if let Err(e) = tokio::task::spawn_blocking(move || usage.sample()).await {
                tracing::error!("the use of the sessions is not read: {e}");
            }
            tokio::time::sleep(SAMPLE_EVERY).await;
        }
    }

    /// Reads every session once. One that is gone is forgotten.
    pub fn sample(&self) {
        // The last readings stand until the new ones are all there.
        let before = self.lock().clone();
        let groups = std::fs::read_dir(&self.groups).into_iter().flatten();
        let read = groups
            .flatten()
            .filter_map(|entry| {
                let unit = entry.file_name();
                let unit = unit.to_str()?;
                let object = names::object_of_unit(unit)
                    .or_else(|| names::object_of_container_unit(unit))?;
                let sample = self.read(&entry.path(), before.get(&object));
                // One that ended meanwhile lacks files that the host has.
                entry.path().exists().then_some((object, sample))
            })
            .collect();
        *self.lock() = read;
    }

    fn read(&self, group: &Path, before: Option<&Sample>) -> Sample {
        let elapsed = self.clock.elapsed();
        let cpu_time: Option<u64> = std::fs::read_to_string(group.join("cpu.stat"))
            .ok()
            .and_then(|text| {
                let time = text.lines().find_map(|l| l.strip_prefix("usage_usec "))?;
                time.trim().parse().ok()
            });
        let cpu = before.and_then(|before| {
            let used = cpu_time?.checked_sub(before.cpu_time?)?;
            let span = u64::try_from(elapsed.checked_sub(before.elapsed)?.as_micros()).ok()?;
            used.checked_mul(1000)?.checked_div(span)
        });
        let number = |file| {
            let text = std::fs::read_to_string(group.join(file)).ok()?;
            text.trim().parse().ok()
        };
        Sample {
            at: self.clock.now(),
            elapsed,
            cpu_time,
            cpu,
            memory: number("memory.current"),
            processes: number("pids.current"),
        }
    }

    /// What a session uses now. The kind is that of its backend, and there is
    /// none for a backend that the configuration names no more.
    #[must_use]
    pub fn of(&self, session: &Session, kind: Option<BackendKind>) -> ResourceUse {
        let object = session.handle.object_name(session.generation);
        self.of_object(session.state, &object, &session.spec.backend, kind)
    }

    fn of_object(
        &self,
        state: SessionState,
        object: &ObjectName,
        backend: &str,
        kind: Option<BackendKind>,
    ) -> ResourceUse {
        let unknown = |reason| ResourceUse::unknown(backend.to_owned(), reason);
        if state != SessionState::Running {
            return unknown(Unread::NotRunning);
        }
        if !matches!(kind, Some(BackendKind::Systemd | BackendKind::Container)) {
            return unknown(Unread::NoReadback);
        }
        let Some(sample) = self.lock().get(object).copied() else {
            return unknown(Unread::NotSampled);
        };
        // The clock of the host can jump, so the age is not its difference.
        if self.clock.elapsed().saturating_sub(sample.elapsed) > STALE_AFTER {
            return ResourceUse {
                sampled_at: Some(sample.at),
                stale: true,
                ..unknown(Unread::Stale)
            };
        }
        // The use of the processor needs two samples. What is missing beside
        // that is a file that this host does not have.
        let reason = if sample.cpu.is_none() && sample.cpu_time.is_some() {
            Some(Unread::NotSampled)
        } else {
            let all = [sample.cpu, sample.memory, sample.processes];
            all.contains(&None).then_some(Unread::NoReadback)
        };
        ResourceUse {
            cpu: Reading(sample.cpu),
            memory: Reading(sample.memory),
            processes: Reading(sample.processes),
            source_backend: backend.to_owned(),
            sampled_at: Some(sample.at),
            stale: false,
            reason,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<ObjectName, Sample>> {
        self.samples.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::time::FakeClock;

    struct Host {
        dir: PathBuf,
        clock: Arc<FakeClock>,
        usage: Usage,
    }

    impl Host {
        fn new() -> Self {
            let id = openseat_studio_types::id::RequestId::new();
            let dir = std::env::temp_dir().join(format!("studio-usage-{id}"));
            std::fs::create_dir_all(&dir).unwrap();
            let clock = Arc::new(FakeClock::at(Timestamp::from_millis(1_000_000)));
            let usage = Usage::below(dir.clone(), clock.clone());
            Self { dir, clock, usage }
        }

        fn group(&self, unit: &str, cpu: u64, memory: &str, processes: &str) {
            let dir = self.dir.join(unit);
            std::fs::create_dir_all(&dir).unwrap();
            let stat = format!("usage_usec {cpu}\nuser_usec 1\n");
            std::fs::write(dir.join("cpu.stat"), stat).unwrap();
            std::fs::write(dir.join("memory.current"), format!("{memory}\n")).unwrap();
            std::fs::write(dir.join("pids.current"), format!("{processes}\n")).unwrap();
        }

        fn running(&self, kind: Option<BackendKind>) -> ResourceUse {
            self.usage
                .of_object(SessionState::Running, &object(), "host", kind)
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn object() -> ObjectName {
        ObjectName::parse("s-kf23mq2x7dpalu4e-g3").unwrap()
    }

    #[test]
    fn a_session_shows_what_its_control_group_says() {
        let host = Host::new();
        for unit in [
            names::session_unit(&object()),
            names::container_unit(&object()),
        ] {
            host.group(&unit, 5_000_000, "1048576", "7");
            host.usage.sample();
            let first = host.running(Some(BackendKind::Systemd));
            assert_eq!(first.memory, Reading(Some(1 << 20)));
            assert_eq!(first.processes, Reading(Some(7)));
            // One reading says nothing about the processor.
            assert_eq!(first.cpu, Reading(None));
            assert_eq!(first.reason, Some(Unread::NotSampled));
            assert_eq!(first.source_backend, "host");
            assert_eq!(first.sampled_at, Some(host.clock.now()));

            // Half a processor for 30 seconds.
            host.clock.advance(SAMPLE_EVERY);
            host.group(&unit, 20_000_000, "2097152", "8");
            host.usage.sample();
            let second = host.running(Some(BackendKind::Systemd));
            assert_eq!(second.cpu, Reading(Some(500)));
            assert_eq!(second.memory, Reading(Some(2 << 20)));
            assert_eq!(second.reason, None);

            std::fs::remove_dir_all(host.dir.join(&unit)).unwrap();
            host.usage.sample();
            let gone = host.running(Some(BackendKind::Systemd));
            assert_eq!(gone.reason, Some(Unread::NotSampled));
            assert_eq!(gone.sampled_at, None);
        }
    }

    #[test]
    fn an_old_sample_keeps_its_time_and_loses_its_numbers() {
        let host = Host::new();
        let unit = names::session_unit(&object());
        host.group(&unit, 1, "1", "1");
        host.usage.sample();
        let at = host.clock.now();
        host.clock.advance(STALE_AFTER);
        assert!(!host.running(Some(BackendKind::Systemd)).stale);
        host.clock.advance(Duration::from_millis(1));
        let old = host.running(Some(BackendKind::Systemd));
        assert!(old.stale);
        assert_eq!((old.memory, old.processes), (Reading(None), Reading(None)));
        assert_eq!(
            (old.sampled_at, old.reason),
            (Some(at), Some(Unread::Stale))
        );
    }

    /// OPS-01: a host without the memory controller never gives the number.
    #[test]
    fn a_number_that_the_host_never_gives_is_no_readback() {
        let host = Host::new();
        let unit = names::session_unit(&object());
        let sample = |cpu| {
            host.group(&unit, cpu, "1", "7");
            std::fs::remove_file(host.dir.join(&unit).join("memory.current")).unwrap();
            host.usage.sample();
            host.running(Some(BackendKind::Systemd))
        };
        // The use of the processor is still to come.
        assert_eq!(sample(0).reason, Some(Unread::NotSampled));
        host.clock.advance(SAMPLE_EVERY);
        let second = sample(30_000_000);
        assert_eq!(second.cpu, Reading(Some(1000)));
        assert_eq!(second.memory, Reading(None));
        assert_eq!(second.reason, Some(Unread::NoReadback));
    }

    /// A reading takes a while. Who asks meanwhile gets the last one.
    #[test]
    fn a_sample_stands_while_the_next_is_read() {
        let host = Host::new();
        let unit = names::session_unit(&object());
        host.group(&unit, 1, "5", "5");
        host.usage.sample();
        // This file gives its text only once somebody writes it.
        let file = host.dir.join(&unit).join("memory.current");
        std::fs::remove_file(&file).unwrap();
        let made = std::process::Command::new("mkfifo").arg(&file).status();
        assert!(made.unwrap().success());
        std::thread::scope(|threads| {
            threads.spawn(|| host.usage.sample());
            // It opens when the other side reads.
            let mut pipe = std::fs::File::create(&file).unwrap();
            let meanwhile = host.running(Some(BackendKind::Systemd));
            std::io::Write::write_all(&mut pipe, b"6\n").unwrap();
            drop(pipe);
            assert_eq!(meanwhile.memory, Reading(Some(5)));
        });
        let after = host.running(Some(BackendKind::Systemd));
        assert_eq!(after.memory, Reading(Some(6)));
    }

    #[test]
    fn nothing_is_made_up() {
        let host = Host::new();
        let unit = names::session_unit(&object());
        host.group(&unit, 1, "max", "");
        host.group("openseat-studio-helper.service", 1, "5", "5");
        host.usage.sample();
        assert_eq!(host.usage.lock().len(), 1);
        let odd = host.running(Some(BackendKind::Systemd));
        assert_eq!((odd.memory, odd.processes), (Reading(None), Reading(None)));
        for kind in [
            Some(BackendKind::Kubernetes),
            Some(BackendKind::External),
            None,
        ] {
            let away = host.running(kind);
            assert_eq!(away.reason, Some(Unread::NoReadback));
            assert_eq!(away.source_backend, "host");
        }
        let kind = Some(BackendKind::Systemd);
        let none = host
            .usage
            .of_object(SessionState::Stopped, &object(), "host", kind);
        assert_eq!(none.reason, Some(Unread::NotRunning));
        assert_eq!(none.memory, Reading(None));
    }
}
