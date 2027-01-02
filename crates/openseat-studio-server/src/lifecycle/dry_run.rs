//! What a reconcile pass would do (RECN-07). It takes no lease and writes
//! nothing, so it may run beside the server.

use super::ask;
use super::reconcile::{Class, FindingId, Found, Picture};
use openseat_studio_launch::Backends;
use openseat_studio_store::Store;
use openseat_studio_store::model::Finding;
use openseat_studio_types::config::{self, Config};
use openseat_studio_types::error::Result;
use openseat_studio_types::id::SessionId;
use openseat_studio_types::launcher::ListScope;
use openseat_studio_types::session::{Intent, Reason};
use openseat_studio_types::time::{Clock, Timestamp};
use openseat_studio_types::units;
use serde::Serialize;
use std::collections::HashMap;

/// The answer of a dry run.
#[derive(Clone, Debug, Serialize)]
#[allow(missing_docs)]
pub struct DryRun {
    /// Always `dry_run`.
    pub mode: &'static str,
    pub taken_at: Timestamp,
    pub backends: Vec<BackendRun>,
}

/// What was found on one backend.
#[derive(Clone, Debug, Default, Serialize)]
#[allow(missing_docs)]
pub struct BackendRun {
    pub backend: String,
    pub listing_complete: bool,
    pub counts: Counts,
    pub findings: Vec<DryFinding>,
    /// Present where the listing could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// How many records and objects have each class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[allow(missing_docs)]
pub struct Counts {
    pub adopt: u32,
    pub adopt_then_fail: u32,
    pub mark_lost: u32,
    pub resume_intent: u32,
    pub continue_intent: u32,
    pub complete: u32,
    pub garbage_collect: u32,
    pub orphan: u32,
    pub foreign: u32,
}

/// One record or object with a class.
#[derive(Clone, Debug, Serialize)]
#[allow(missing_docs)]
pub struct DryFinding {
    pub class: Class,
    pub session: Option<SessionId>,
    pub generation: Option<u32>,
    pub object: Option<String>,
    pub action: &'static str,
    pub reason: Option<Reason>,
    pub first_seen_at: Option<Timestamp>,
    pub grace_elapsed: Option<bool>,
    pub why: String,
}

/// Classifies what every backend has, or the one that is named.
pub async fn dry_run(
    config: &Config,
    store: &dyn Store,
    clock: &dyn Clock,
    backends: &Backends,
    only: Option<&str>,
) -> Result<DryRun> {
    let installation = store.installation_id().await?;
    let stored: HashMap<FindingId, Finding> = store
        .findings()
        .await?
        .into_iter()
        .map(|f| ((f.key.clone(), f.class.clone()), f))
        .collect();
    let now = clock.now();
    let mut runs = Vec::new();
    for (name, launcher) in backends.iter() {
        if only.is_some_and(|only| only != name) {
            continue;
        }
        let mut run = BackendRun {
            backend: name.to_owned(),
            ..BackendRun::default()
        };
        match ask(launcher.list(ListScope::Studio)).await {
            Ok(listing) if listing.complete || !listing.incomplete_for.is_empty() => {
                run.listing_complete = listing.complete;
                if !listing.complete {
                    run.note = Some(format!(
                        "The listing is not complete for {}, so nothing is known about what is \
                         missing of theirs.",
                        listing.incomplete_for.join(", ")
                    ));
                }
                let picture = Picture::read(store, name, listing).await?;
                let (found, foreign) = picture.classify(installation);
                run.counts = count(&found, foreign);
                run.findings = found
                    .iter()
                    .map(|f| describe(f, stored.get(&f.id(name)), &config.lifecycle, now))
                    .collect();
            }
            Ok(_) => {
                run.note =
                    Some("The listing is not complete, so nothing is known about it.".to_owned());
            }
            Err(error) => {
                run.note = Some(format!("The listing could not be read: {}.", error.code));
            }
        }
        runs.push(run);
    }
    Ok(DryRun {
        mode: "dry_run",
        taken_at: now,
        backends: runs,
    })
}

fn count(found: &[Found], foreign: u32) -> Counts {
    let mut counts = Counts {
        foreign,
        ..Counts::default()
    };
    for one in found {
        *match one.class {
            Class::Adopt => &mut counts.adopt,
            Class::AdoptThenFail => &mut counts.adopt_then_fail,
            Class::MarkLost => &mut counts.mark_lost,
            Class::ResumeIntent => &mut counts.resume_intent,
            Class::ContinueIntent => &mut counts.continue_intent,
            Class::Complete => &mut counts.complete,
            Class::GarbageCollect => &mut counts.garbage_collect,
            Class::Orphan => &mut counts.orphan,
        } += 1;
    }
    counts
}

/// Tells what a pass would do about one thing, and why.
pub(super) fn describe(
    found: &Found,
    finding: Option<&Finding>,
    config: &config::Lifecycle,
    now: Timestamp,
) -> DryFinding {
    let deletes = found
        .record
        .as_ref()
        .is_some_and(|s| s.intent == Intent::Delete);
    let state = found.record.as_ref().map_or("absent", |s| s.state.as_str());
    let (action, reason, grace, holds) = match found.class {
        Class::Adopt => (
            "keep",
            None,
            None,
            format!("The record is {state} and the object exists."),
        ),
        Class::AdoptThenFail => (
            "set_failed",
            Some(Reason::ObjectExited),
            None,
            "The record is running and the object has ended.".to_owned(),
        ),
        Class::MarkLost => (
            "set_lost",
            Some(Reason::ObjectMissing),
            Some(config.lost_grace),
            "The record is running and the listing shows no object.".to_owned(),
        ),
        Class::ResumeIntent => (
            "start_again",
            None,
            None,
            format!("The record is {state}, and the worker goes on with the start."),
        ),
        Class::ContinueIntent => (
            if deletes {
                "retry_delete"
            } else {
                "retry_stop"
            },
            None,
            None,
            format!("The record is {state} and an object exists."),
        ),
        Class::Complete => (
            if deletes {
                "set_deleted"
            } else {
                "set_stopped"
            },
            None,
            None,
            format!("The record is {state} and no object exists."),
        ),
        Class::GarbageCollect if found.is_late() => (
            "remove",
            None,
            Some(units::Duration::secs(0)),
            "The session failed while it was being stopped.".to_owned(),
        ),
        Class::Orphan if found.is_late() => (
            "remove",
            None,
            Some(units::Duration::secs(0)),
            "A start made the object after its session had ended.".to_owned(),
        ),
        Class::GarbageCollect => (
            "remove",
            None,
            Some(config.gc_grace),
            "The generation is lower than the record's.".to_owned(),
        ),
        Class::Orphan => (
            if config.remove_orphans {
                "remove"
            } else {
                "report"
            },
            None,
            Some(config.orphan_grace),
            "No session owns the object.".to_owned(),
        ),
    };
    let finding = finding.filter(|_| grace.is_some());
    let first_seen_at = finding.map(|f| f.first_seen_at);
    let grace_elapsed =
        grace.map(|grace| first_seen_at.is_some_and(|first| now >= first.plus(grace.std())));
    let mut why = holds;
    if grace.is_some() {
        why += match (finding, grace_elapsed) {
            (None, _) => " No applying pass has seen it yet.",
            (_, Some(true)) => " The grace has passed.",
            _ => " The grace has not passed.",
        };
        why += if found.class == Class::Orphan && !config.remove_orphans && !found.is_late() {
            " The action is report."
        } else {
            " It also needs two complete listings, the last one in the run that acts."
        };
    }
    let object = found.object.as_ref();
    DryFinding {
        class: found.class,
        session: object
            .map(|o| o.session_id)
            .or(found.record.as_ref().map(|s| s.id)),
        generation: object
            .map(|o| o.generation)
            .or(found.record.as_ref().map(|s| s.generation)),
        object: object.map(|o| o.reference.name.to_string()),
        action,
        reason,
        first_seen_at,
        grace_elapsed,
        why,
    }
}
