//! The report about the backends: CHK-LIFE (BKND-02).

use super::Surroundings;
use super::report::{Area, BackendReport, Probe, is_not_shown, with_code};
use crate::lifecycle::{Counts, dry_run};
use openseat_studio_launch::DynLauncher;
use openseat_studio_types::config::{Backend, Config};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::launcher::{BackendKind, Capabilities, Protection};
use std::time::{Duration, Instant};

/// The time for the agent route and the whole life of a canary.
const DEADLINE: Duration = Duration::from_secs(120);
/// The time for an answer that starts nothing.
const ANSWER: Duration = Duration::from_secs(15);

const REACHABLE: &str = "CHK-LIFE-01";
const PROTECTIONS: &str = "CHK-LIFE-02";
const ROUTE: &str = "CHK-LIFE-03";
const CANARY: &str = "CHK-LIFE-04";
const RECONCILE: &str = "CHK-LIFE-05";

pub(super) async fn probes(
    config: &Config,
    around: &Surroundings,
    external: bool,
    out: &mut Vec<Probe>,
) -> Vec<BackendReport> {
    let mut reports = Vec::new();
    for backend in &config.backends {
        let name = &backend.name;
        let mut report = BackendReport {
            name: name.clone(),
            kind: backend.kind.as_str(),
            default: backend.default,
            capabilities: None,
        };
        let launcher = around.backends.get(name);
        // The canary runs first, because it changes what the backend can
        // show. The lines keep the order of their ids.
        let external = match (&launcher, external) {
            (Ok(launcher), true) => of_launcher(name, launcher.as_ref()).await,
            (Err(error), true) => [ROUTE, CANARY].map(|id| no_backend(id, name, error)).into(),
            (_, false) => Vec::new(),
        };
        let answer = match &launcher {
            Ok(launcher) => ask(launcher.as_ref()).await,
            Err(error) => Err(error.clone()),
        };
        out.push(reachable(backend, answer.as_ref().err()));
        out.push(match &answer {
            Ok(answer) => protections(name, answer),
            Err(_) => Probe::not_run(
                PROTECTIONS,
                Area::Backends,
                format!("backend {name}: its protections are not known"),
                format!("see {REACHABLE}"),
            )
            .about(name),
        });
        out.extend(external);
        out.push(reconcile(config, around, name).await);
        report.capabilities = answer.ok();
        reports.push(report);
    }
    out.push(access(config));
    reports
}

/// The answer of the backend itself, and never the one that a server keeps.
async fn ask(launcher: &dyn DynLauncher) -> Result<Capabilities, Error> {
    let answer = tokio::time::timeout(ANSWER, launcher.capabilities())
        .await
        .map_err(|_| {
            Error::new(
                ErrorCode::LauncherUnavailable,
                "It did not answer within 15 seconds.",
            )
        })??;
    answer.check()?;
    Ok(answer)
}

fn no_backend(id: &str, name: &str, error: &Error) -> Probe {
    Probe::not_run(
        id,
        Area::Backends,
        format!("backend {name}: {}", with_code(error)),
        format!("see {REACHABLE}"),
    )
    .about(name)
}

async fn of_launcher(name: &str, launcher: &dyn DynLauncher) -> Vec<Probe> {
    let ids = [ROUTE, CANARY];
    let call = launcher.check(Instant::now() + DEADLINE);
    let results = match tokio::time::timeout(DEADLINE, call).await {
        Ok(Ok(report)) => report.results,
        Ok(Err(error)) => return ids.map(|id| no_backend(id, name, &error)).into(),
        Err(_) => {
            return ids
                .map(|id| {
                    Probe::problem(
                        id,
                        Area::Backends,
                        format!("backend {name}: its check operation did not answer within 120 seconds"),
                        "the time of 120 seconds has passed: look at the backend, and run the command again",
                    )
                    .about(name)
                })
                .into();
        }
    };
    ids.map(|id| {
        results.iter().find(|r| r.chk == id).map_or_else(
            // What nobody has said is not taken for good.
            || {
                Probe::not_run(
                    id,
                    Area::Backends,
                    format!("backend {name}: its check operation gave no result for this probe"),
                    "look at the log of openseat-studio-helper, and run the command again",
                )
                .about(name)
            },
            |r| Probe::of_backend(name, r.clone()),
        )
    })
    .into()
}

fn reachable(backend: &Backend, failure: Option<&Error>) -> Probe {
    let (name, kind) = (&backend.name, backend.kind.as_str());
    let line = format!("backend {name} ({kind}): ");
    match failure {
        None => Probe::ok(REACHABLE, Area::Backends, format!("{line}reachable")),
        Some(error) => Probe::problem(
            REACHABLE,
            Area::Backends,
            format!("{line}{}", with_code(error)),
            match backend.kind {
                BackendKind::Kubernetes => {
                    "look at the cluster and the way to it: openseat-studio check --probe-external tries each part"
                }
                _ => {
                    "start openseat-studio-helper.socket, and run check as root or as the account openseat-studio"
                }
            },
        ),
    }
    .about(name)
}

fn protections(name: &str, answer: &Capabilities) -> Probe {
    use openseat_studio_types::launcher::Established::{Derived, Tested};
    let state = |p: &Protection| answer.protections.get(p);
    let is_baseline = |p: &Protection| Protection::BASELINE.contains(p);
    let names = |list: &[Protection]| {
        let names: Vec<&str> = list.iter().map(|p| p.as_str()).collect();
        names.join(", ")
    };
    let (mut bad, mut not_shown, mut optional) = (Vec::new(), Vec::new(), Vec::new());
    for protection in Protection::ALL {
        match state(protection) {
            Some(s) if s.is_met() => {}
            _ if !is_baseline(protection) => optional.push(*protection),
            Some(s) if is_not_shown(s) => not_shown.push(*protection),
            _ => bad.push(*protection),
        }
    }
    let mut lines = Vec::new();
    if !bad.is_empty() {
        lines.push(format!(
            "backend {name}: it does not provide {} ({})",
            names(&bad),
            ErrorCode::LauncherProtectionMissing
        ));
    }
    if !not_shown.is_empty() {
        lines.push(format!(
            "backend {name}: not shown, and only the canary can show it: {}",
            names(&not_shown)
        ));
    }
    if !optional.is_empty() {
        lines.push(format!(
            "backend {name}: optional and not provided: {}",
            names(&optional)
        ));
    }
    let mut probe = if !bad.is_empty() {
        Probe::problem(
            PROTECTIONS,
            Area::Backends,
            "",
            format!(
                "see the table of protections of the backend {name} for what is wrong with {}",
                names(&bad)
            ),
        )
    } else if !not_shown.is_empty() {
        Probe::not_run(
            PROTECTIONS,
            Area::Backends,
            "",
            format!(
                "run check with --probe-external and canary accounts for the backend {name}, so that {CANARY} tries {}",
                names(&not_shown)
            ),
        )
    } else if !optional.is_empty() {
        Probe::warning(PROTECTIONS, Area::Backends, "")
    } else {
        let count = |wanted| {
            let states = answer.protections.values();
            states.filter(|s| s.established == wanted).count()
        };
        lines.push(format!(
            "backend {name}: {} tested, {} derived, no baseline protection missing",
            count(Tested),
            count(Derived)
        ));
        Probe::ok(PROTECTIONS, Area::Backends, "")
    };
    probe.lines = lines;
    probe.about(name)
}

/// What the next pass over the backend would do.
async fn reconcile(config: &Config, around: &Surroundings, name: &str) -> Probe {
    let line = |c: Counts| {
        format!(
            "backend {name}: reconcile dry run: {} adopt, {} mark lost, {} garbage-collect, {} orphan, {} foreign",
            c.adopt + c.adopt_then_fail,
            c.mark_lost,
            c.garbage_collect,
            c.orphan,
            c.foreign
        )
    };
    let not_run = |why: String, fix: String| {
        Probe::not_run(
            RECONCILE,
            Area::Backends,
            format!("backend {name}: no reconcile dry run: {why}"),
            fix,
        )
        .about(name)
    };
    let store = match &around.store {
        Ok(Some(store)) => store,
        // An installation that is not there yet has no objects.
        Ok(None) => {
            return Probe::ok(RECONCILE, Area::Backends, line(Counts::default())).about(name);
        }
        Err(error) => return not_run(with_code(error), "see CHK-CFG-07".to_owned()),
    };
    let clock = around.clock.as_ref();
    let run = dry_run(config, store.as_ref(), clock, &around.backends, Some(name)).await;
    let run = match run.map(|r| r.backends.into_iter().next()) {
        Ok(Some(run)) => run,
        Ok(None) => {
            return not_run(
                "the backend is not there".into(),
                format!("see {REACHABLE}"),
            );
        }
        Err(error) => return not_run(with_code(&error), "see CHK-CFG-07".to_owned()),
    };
    if !run.listing_complete {
        let note = run.note.unwrap_or_default();
        return Probe::problem(
            RECONCILE,
            Area::Backends,
            format!("backend {name}: reconcile dry run: {note}"),
            format!("see {REACHABLE}, and run the command again"),
        )
        .about(name);
    }
    let line = line(run.counts);
    if run.counts.orphan + run.counts.mark_lost > 0 {
        Probe::warning(
            RECONCILE,
            Area::Backends,
            format!("{line}; see openseat-studio reconcile --dry-run"),
        )
    } else {
        Probe::ok(RECONCILE, Area::Backends, line)
    }
    .about(name)
}

/// CHK-LIFE-06: whether anybody can start a session at all.
fn access(config: &Config) -> Probe {
    const ID: &str = "CHK-LIFE-06";
    let open_to = |role: &str| {
        config.backends.iter().any(|b| {
            let all =
                b.allow_users.is_empty() && b.allow_groups.is_empty() && b.allow_roles.is_empty();
            // Whoever is signed in has the role `user`.
            all || b.allow_roles.iter().any(|r| r == role || r == "user")
        })
    };
    let nobody = match (open_to("user"), open_to("administrator")) {
        (true, _) => {
            return Probe::ok(
                ID,
                Area::Backends,
                "backend access: open to users and administrators",
            );
        }
        (false, true) => "no backend is open to users by role",
        (false, false) => "no backend is open to users or administrators by role",
    };
    Probe::warning(
        ID,
        Area::Backends,
        format!(
            "backend access: {nobody}; the people and groups in allow_users and allow_groups are not judged"
        ),
    )
}
