//! What a person reads. No program may read it: the form of the API is
//! there for that (CLI-03).

use crate::output::{clean, facts, opt, table};
use openseat_studio_types::api::*;
use openseat_studio_types::audit::AuditEvent;
use openseat_studio_types::launcher::{Established, evidence_and_detail};
use openseat_studio_types::offline::OfflineStatus;
use openseat_studio_types::usage::{Reading, ResourceUse, UseSummary, bytes, cores};
use serde::Serialize;
use serde_json::Value;

/// A value of the API as its word.
pub fn word(value: &impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(text)) => text,
        Ok(other) => other.to_string(),
        Err(_) => "?".into(),
    }
}

fn words(values: impl IntoIterator<Item = impl Serialize>) -> String {
    let words: Vec<_> = values.into_iter().map(|v| word(&v)).collect();
    words.join(", ")
}

/// A page of a list. That more rows exist is always said.
fn page<T>(list: &List<T>, headers: &[&str], row: impl Fn(&T) -> Vec<String>) -> String {
    let rows: Vec<_> = list.items.iter().map(row).collect();
    let mut text = if rows.is_empty() {
        "Nothing to show.".to_owned()
    } else {
        table(headers, &rows)
    };
    if let Some(cursor) = &list.next_cursor {
        text.push_str(&format!(
            "\nMore rows exist. The next page: --cursor {}",
            clean(cursor)
        ));
    }
    text
}

pub fn me(me: &Me) -> String {
    facts(&[
        ("name", me.name.clone()),
        ("display name", opt(me.display_name.as_ref())),
        ("roles", words(&me.roles)),
        ("id", me.id.to_string()),
    ])
}

pub fn presets(list: &List<PresetView>) -> String {
    let headers = ["NAME", "TITLE", "SESSION TYPES", "RESOURCE PROFILES"];
    page(list, &headers, |p| {
        vec![
            p.name.clone(),
            p.title.clone(),
            p.session_types.join(", "),
            p.resource_profiles.join(", "),
        ]
    })
}

pub fn session_types(list: &List<SessionTypeView>) -> String {
    page(list, &["NAME", "TITLE", "PRODUCT", "LICENCE"], |t| {
        vec![
            t.name.clone(),
            t.title.clone(),
            t.product.clone(),
            t.licence.clone(),
        ]
    })
}

pub fn profiles(list: &List<ProfileView>) -> String {
    page(list, &["NAME", "CPU", "MEMORY", "PROCESSES"], |p| {
        vec![
            p.name.clone(),
            opt(p.cpu.as_ref()),
            opt(p.memory.as_ref()),
            opt(p.processes),
        ]
    })
}

pub fn backends(list: &List<BackendView>) -> String {
    page(list, &["NAME", "KIND", "DEFAULT"], |b| {
        vec![
            b.name.clone(),
            b.kind.to_string(),
            if b.default { "yes" } else { "" }.into(),
        ]
    })
}

/// The three numbers of a use. What nobody read is `unknown` and not zero.
fn numbers(cpu: Reading, memory: Reading, processes: Reading) -> [String; 3] {
    let or = |value: Option<String>| value.unwrap_or_else(|| "unknown".to_owned());
    [
        or(cpu.0.map(cores)),
        or(memory.0.map(bytes)),
        or(processes.0.map(|n| n.to_string())),
    ]
}

/// When a use was read, and why something in it is unknown.
fn measured(used: &ResourceUse) -> String {
    let at = used.sampled_at.map(|at| at.to_string());
    let why = used.reason.map(|reason| word(&reason));
    at.into_iter().chain(why).collect::<Vec<_>>().join(" ")
}

pub fn sessions(list: &List<SessionView>) -> String {
    // The API names the owners to an administrator only.
    let owners = list.items.iter().any(|s| s.owner_name.is_some());
    let mut headers = vec!["ID", "HANDLE", "TYPE", "BACKEND", "STATE", "SINCE"];
    headers.extend(["CPU", "MEMORY", "PROCESSES", "MEASURED"]);
    headers.extend(owners.then_some("OWNER"));
    page(list, &headers, |s| {
        let mut row = vec![
            s.id.to_string(),
            s.handle.to_string(),
            s.session_type.clone(),
            s.backend.clone(),
            s.state.to_string(),
            s.state_changed_at.to_string(),
        ];
        let used = s.resource_use.as_ref();
        let none = Reading(None);
        row.extend(used.map_or_else(
            || numbers(none, none, none),
            |u| numbers(u.cpu, u.memory, u.processes),
        ));
        row.push(used.map(measured).unwrap_or_default());
        row.extend(owners.then(|| opt(s.owner_name.as_ref())));
        row
    })
}

pub fn session(s: &SessionView) -> String {
    let reason = if s.reason.reason.detail.is_empty() {
        s.reason.text.clone()
    } else {
        format!("{} {}", s.reason.text, s.reason.reason.detail)
    };
    let mut text = facts(&[
        ("id", s.id.to_string()),
        ("handle", s.handle.to_string()),
        ("state", s.state.to_string()),
        ("reason", reason),
        ("session type", s.session_type.clone()),
        ("resource profile", s.resource_profile.clone()),
        ("backend", s.backend.clone()),
        ("owner", s.owner.to_string()),
        ("name of the owner", opt(s.owner_name.as_ref())),
        ("account", opt(s.identity_name.as_ref())),
        ("generation", s.generation.to_string()),
        ("created", s.created_at.to_string()),
        ("state changed", s.state_changed_at.to_string()),
        ("last activity", opt(s.last_activity_at)),
    ]);
    if let Some(used) = &s.resource_use {
        let [cpu, memory, processes] = numbers(used.cpu, used.memory, used.processes);
        text.push_str(&format!(
            "\nuses CPU {cpu}, memory {memory}, processes {processes} on {} ({})",
            clean(&used.source_backend),
            measured(used)
        ));
    }
    for w in &s.warnings {
        let what = match w.policy_cause {
            PolicyCause::Idle => "idle limit",
            PolicyCause::Lifetime => "longest run time",
        };
        let then = match (w.warn_only, &w.held_by) {
            (true, _) => "it is not stopped, because nothing tells whether it is busy".to_owned(),
            (false, Some(by)) => format!("it is not stopped while it is busy ({})", clean(by)),
            (false, None) => "it is stopped then".to_owned(),
        };
        text.push_str(&format!("\nwarning: {what} at {}: {then}", w.deadline));
        if let Some(left) = w.keep_alives_left {
            text.push_str(&format!("; it can be kept {left} more times"));
        }
    }
    text
}

pub fn force_deleted(answer: &ForceDeleted) -> String {
    let mut text = session(&answer.session);
    if answer.leftover_objects.is_empty() {
        text.push_str("\nNo object of the session is known to be left.");
    }
    for object in &answer.leftover_objects {
        text.push_str(&format!("\nwarning: {} may still exist", clean(object)));
    }
    text
}

pub fn opened(answer: &OpenAnswer) -> String {
    clean(&answer.url)
}

pub fn log(log: &LogView) -> String {
    let mut lines: Vec<String> = log
        .lines
        .iter()
        .map(|l| format!("{} {} {}", l.at, clean(&l.stream), clean(&l.text)))
        .collect();
    if log.truncated {
        lines.insert(0, "(earlier lines are not kept)".into());
    }
    lines.extend(log.note.as_ref().map(|note| format!("({})", clean(note))));
    if lines.is_empty() {
        lines.push("(no lines)".into());
    }
    lines.join("\n")
}

/// Who gets in by a share, until when.
fn share(g: &GrantView) -> String {
    let mut text = word(&g.audience);
    if !g.principals.is_empty() {
        let who = g.principals.iter().map(|p| match &p.name {
            Some(name) if word(&p.principal).starts_with("user:") => format!("user:{name}"),
            _ => word(&p.principal),
        });
        text.push_str(&format!(" ({})", who.collect::<Vec<_>>().join(", ")));
    }
    match g.expires_at {
        Some(at) if g.expired => text.push_str(&format!(", expired at {at}")),
        Some(at) => text.push_str(&format!(", until {at}")),
        None => text.push_str(", until the session stops"),
    }
    text
}

pub fn ports(view: &PortsView) -> String {
    let mut rows = Vec::new();
    for p in &view.ports {
        let name = p.path.clone().unwrap_or_else(|| opt(p.port));
        let why = p.reason.map(|r| r.text().to_owned());
        let address = p.url.clone().or(why).unwrap_or_default();
        rows.push(vec![name, word(&p.audience), address, String::new()]);
        for g in &p.grants {
            let id = g.id.to_string();
            rows.push(vec![String::new(), String::new(), share(g), id]);
        }
    }
    let mut text = if rows.is_empty() {
        "Nothing listens in the session.".to_owned()
    } else {
        table(&["PORT", "OPEN TO", "ADDRESS OR SHARE", "SHARE ID"], &rows)
    };
    if view.stale {
        text.push_str(&format!(
            "\nwarning: this is the state of {}. The session has said nothing since.",
            view.reported_at
        ));
    }
    text
}

pub fn shared(s: &SharedPort) -> String {
    let mut text = facts(&[
        ("share", s.grant.id.to_string()),
        ("port", s.grant.port.to_string()),
        ("open to", share(&s.grant)),
        ("address", s.url.clone()),
    ]);
    if let Some(link) = &s.public_link {
        text.push_str(&format!(
            "\npublic link: {}\nWhoever has the link gets in. It is shown this once.",
            clean(link.expose())
        ));
    }
    text
}

pub fn tokens(list: &List<TokenView>) -> String {
    let headers = ["ID", "LABEL", "SCOPES", "EXPIRES", "LAST USED", "REVOKED"];
    page(list, &headers, |t| {
        vec![
            t.id.to_string(),
            t.label.clone(),
            words(&t.scopes),
            t.expires_at.to_string(),
            opt(t.last_used_at),
            opt(t.revoked_at),
        ]
    })
}

pub fn sign_ins(list: &List<SignInSessionView>) -> String {
    let headers = ["ID", "METHOD", "SINCE", "LAST ACTIVE", "EXPIRES"];
    page(list, &headers, |s| {
        vec![
            s.id.to_string(),
            word(&s.method),
            s.created_at.to_string(),
            s.last_active_at.to_string(),
            s.expires_at.to_string(),
        ]
    })
}

/// What stands behind the sum of a person: the backends that were read and
/// the time, and what is missing. Without a session it is the reason alone.
fn sum_of(used: &UseSummary) -> String {
    let backends = used.source_backends.iter().map(|name| clean(name));
    let at = used.sampled_at.map(|at| at.to_string());
    let why = used.reason.map(|reason| word(&reason));
    let source = backends.chain(at).chain(why).collect::<Vec<_>>().join(", ");
    if used.unread.is_empty() {
        return source;
    }
    let missing: Vec<_> = used
        .unread
        .iter()
        .map(|one| {
            let backend = clean(&one.source_backend);
            format!("{} ({backend}, {})", one.session, word(&one.reason))
        })
        .collect();
    format!("{source}; not measured: {}", missing.join(", "))
}

pub fn users(list: &List<UserView>) -> String {
    let headers = [
        "ID",
        "NAME",
        "ROLES",
        "DISABLED",
        "RUNNING",
        "CPU",
        "MEMORY",
        "PROCESSES",
        "MEASURED",
    ];
    page(list, &headers, |u| {
        let none = UseSummary::of(&[]);
        let used = u.resource_use.as_ref().unwrap_or(&none);
        let mut row = vec![
            u.id.to_string(),
            u.name.clone(),
            words(&u.roles),
            opt(u.disabled_at),
            used.running.to_string(),
        ];
        row.extend(numbers(used.cpu, used.memory, used.processes));
        row.push(sum_of(used));
        row
    })
}

pub fn user(u: &UserView) -> String {
    let mut text = facts(&[
        ("id", u.id.to_string()),
        ("name", u.name.clone()),
        ("display name", opt(u.display_name.as_ref())),
        ("roles", words(&u.roles)),
        ("created", u.created_at.to_string()),
        ("disabled", opt(u.disabled_at)),
    ]);
    if let Some(used) = &u.resource_use {
        let [cpu, memory, processes] = numbers(used.cpu, used.memory, used.processes);
        text.push_str(&format!(
            "\n{} sessions run and use CPU {cpu}, memory {memory}, processes {processes} ({})",
            used.running,
            sum_of(used)
        ));
    }
    for identity in &u.login_identities {
        text.push_str(&format!(
            "\nsigns in with {} as {} ({})",
            word(&identity.method),
            clean(&identity.account_key),
            identity.id
        ));
    }
    for pin in &u.identity_pins {
        text.push_str(&format!(
            "\nis {} (uid {}, gid {}) on {}, pinned {}",
            clean(&pin.name),
            pin.uid,
            pin.gid,
            clean(&pin.backend),
            pin.pinned_at
        ));
    }
    text
}

pub fn events(list: &List<AuditEvent>) -> String {
    let headers = ["SEQ", "TIME", "KIND", "OUTCOME", "ACTOR", "SUBJECT"];
    page(list, &headers, |e| {
        vec![
            e.seq.to_string(),
            e.created_at.to_string(),
            e.kind.to_string(),
            word(&e.outcome),
            e.actor
                .id
                .map_or_else(|| word(&e.actor.kind), |id| id.to_string()),
            opt(e.subject.id.as_ref()),
        ]
    })
}

pub fn event(e: &AuditEvent) -> String {
    // The detail differs from kind to kind, so all of it is shown as it is.
    match serde_json::to_string_pretty(e) {
        Ok(text) => text.lines().map(clean).collect::<Vec<_>>().join("\n"),
        Err(_) => "?".into(),
    }
}

/// Protections in their order. What is not shown to hold gets a warning.
fn protections(list: &[ProtectionView]) -> String {
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|p| {
            let good = matches!(p.state, Established::Tested | Established::Derived);
            let state = match p.state {
                state if good => state.to_string(),
                state => format!("warning: {state}"),
            };
            let checked = p.checked_at.map(|at| at.to_string());
            vec![
                format!("  {}", p.name),
                state,
                checked.unwrap_or_else(|| "unchecked".to_owned()),
                evidence_and_detail(&p.evidence, &p.detail),
            ]
        })
        .collect();
    table(&["  PROTECTION", "STATE", "CHECKED", "WHY"], &rows)
}

fn available(yes: bool) -> &'static str {
    if yes { "available" } else { "not available" }
}

pub fn backend_status(list: &List<BackendStatus>) -> String {
    let entries = list.items.iter().map(|b| {
        format!(
            "{} ({}): {}\n{}",
            clean(&b.backend),
            b.kind,
            available(b.available),
            protections(&b.protections)
        )
    });
    entries.collect::<Vec<_>>().join("\n\n")
}

pub fn session_type_status(status: &SessionTypeStatus) -> String {
    let on = if status.enabled { "on" } else { "off" };
    let mut text = format!("{} is {on}.", clean(&status.session_type));
    for b in &status.backends {
        text.push_str(&format!(
            "\n\n{}: {}\n{}",
            clean(&b.backend),
            available(b.available),
            protections(&b.protections)
        ));
    }
    text
}

pub fn store_status(s: &StoreStatus) -> String {
    let pending = match s.pending_migrations.as_slice() {
        [] => "none".into(),
        some => words(some),
    };
    facts(&[
        ("store", s.kind.clone()),
        ("schema", s.schema_version.to_string()),
        ("schema of the server", s.binary_schema_version.to_string()),
        ("oldest server that works", s.min_binary_version.clone()),
        ("pending migrations", pending),
        ("lease holder", opt(s.lease_holder.as_ref())),
        ("lease epoch", opt(s.lease_epoch)),
        ("lease expires", opt(s.lease_expires_at)),
        ("draining since", opt(s.drain_opened_at)),
    ])
}

pub fn offline(status: &OfflineStatus) -> String {
    let rows: Vec<Vec<String>> = status
        .items
        .iter()
        .map(|a| {
            vec![
                a.kind.as_str().to_owned(),
                a.artefact.clone(),
                opt(a.digest.as_ref()),
                opt(a.mirror.as_ref()),
                a.present.as_str().to_owned(),
            ]
        })
        .collect();
    let headers = ["KIND", "ARTEFACT", "DIGEST", "MIRROR", "PRESENT"];
    let list = if rows.is_empty() {
        "No launch needs a mirror.".to_owned()
    } else {
        table(&headers, &rows)
    };
    let problem = status.problem.as_ref();
    let problem = problem.map_or(String::new(), |p| format!("\n{}", clean(p)));
    format!("{list}{problem}\nmeasured {}", status.checked_at)
}

pub fn backup_status(s: &BackupStatus) -> String {
    let Some(last) = &s.backup else {
        return "no backup is recorded".to_owned();
    };
    let whole = if last.verified {
        "yes"
    } else {
        "not from this host, or not in time, or its files are not what was recorded"
    };
    facts(&[
        ("state of", last.created_at.to_string()),
        ("age", format!("{} s", last.age_seconds)),
        ("store", last.store_kind.clone()),
        ("schema", last.schema_version.to_string()),
        ("manifest", last.manifest_checksum.clone()),
        ("verified", whole.to_owned()),
    ])
}

pub fn telemetry_status(s: &TelemetryStatus) -> String {
    let collector = if s.endpoint_set {
        "set"
    } else {
        "none, nothing is sent"
    };
    facts(&[
        ("collector", collector.into()),
        ("protocol", s.protocol.clone()),
        ("semantic conventions", s.semantic_conventions.clone()),
        ("last export", opt(s.last_export_at)),
        ("last error", opt(s.last_export_error.as_ref())),
    ])
}

pub fn orphans(list: &OrphanList) -> String {
    let rows: Vec<Vec<String>> = list
        .items
        .iter()
        .map(|o| {
            vec![
                o.backend.clone(),
                o.object.clone(),
                opt(o.session_id),
                o.first_seen_at.to_string(),
                opt(o.removable_at),
            ]
        })
        .collect();
    let headers = ["BACKEND", "OBJECT", "SESSION", "FIRST SEEN", "REMOVABLE"];
    let mut text = if rows.is_empty() {
        "No orphans.".to_owned()
    } else {
        table(&headers, &rows)
    };
    for foreign in list.foreign.iter().filter(|f| f.count > 0) {
        text.push_str(&format!(
            "\n{} objects on {} belong to another installation.",
            foreign.count,
            clean(&foreign.backend)
        ));
    }
    text
}

pub fn policy(view: &PolicyView) -> String {
    let Some(policy) = &view.policy else {
        return NO_POLICY.to_owned();
    };
    let member = |rule: &serde_json::Value, name: &str| {
        let text = rule[name].as_str().unwrap_or("-");
        clean(text).to_string()
    };
    let rows: Vec<Vec<String>> = policy
        .rules
        .iter()
        .map(|rule| {
            let fields = rule.as_object().into_iter().flatten();
            let fields: Vec<String> = fields
                .filter(|(name, _)| !["id", "effect", "reason"].contains(&name.as_str()))
                .map(|(name, value)| format!("{name}={value}"))
                .collect();
            let fields = match fields.as_slice() {
                [] => "every launch".to_owned(),
                some => clean(&some.join(" ")).to_string(),
            };
            let of = |name| member(rule, name);
            vec![of("id"), of("effect"), fields, of("reason")]
        })
        .collect();
    let rules = if rows.is_empty() {
        "No rules, so every launch is denied.".to_owned()
    } else {
        table(&["RULE", "EFFECT", "WHERE", "REASON"], &rows)
    };
    format!(
        "Version {}, digest {}\n\n{rules}",
        policy.policy_version,
        clean(&policy.policy_digest)
    )
}

const NO_POLICY: &str = "There is no launch policy. The access lists and the presets decide.";

pub fn decision(answer: &PolicyAnswer) -> String {
    let Some(decision) = &answer.decision else {
        return NO_POLICY.to_owned();
    };
    let rules: Vec<String> = decision
        .determining_rules
        .iter()
        .map(|r| format!("{} ({})", r.id, r.reason))
        .collect();
    let mut rows = vec![
        ("effect", decision.effect.clone()),
        ("reason code", decision.reason_code.clone()),
        (
            "rules",
            if rules.is_empty() {
                "none".into()
            } else {
                rules.join(", ")
            },
        ),
        ("digest", decision.policy_digest.clone()),
    ];
    let known = decision.facts.as_ref().and_then(|f| f.as_object());
    for (name, value) in known.into_iter().flatten() {
        rows.push((name, value.to_string()));
    }
    facts(&rows)
}

pub fn entry(entry: &ErrorEntry) -> String {
    facts(&[
        ("code", entry.code.to_string()),
        ("what happened", entry.what_happened.clone()),
        ("likely cause", entry.likely_cause.clone()),
        ("what you can do", entry.user_action.clone()),
        ("what the operator can do", entry.operator_action.clone()),
        ("try again", entry.retryable.clone()),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_without_a_time_is_unchecked() {
        let one = |at: Value| {
            json!({"name": "peer_isolation", "state": "partial", "evidence": "e",
            "checked_at": at, "detail": "d"})
        };
        let time = "2026-01-02T03:04:05.000Z";
        let list = json!([one(json!(null)), one(json!(time))]);
        let list: Vec<ProtectionView> = serde_json::from_value(list).unwrap();
        let shown = protections(&list);
        assert_eq!(shown.matches("warning: partial").count(), 2, "{shown}");
        assert!(
            shown.contains("unchecked") && shown.contains(time),
            "{shown}"
        );
    }

    /// OPS-02: a claim stays a claim, and a restriction is never lost.
    #[test]
    fn evidence_and_detail_stand_together() {
        let one = |state: &str, evidence: &str, detail: &str| {
            json!({"name": "network_policy", "state": state, "evidence": evidence,
            "checked_at": null, "detail": detail})
        };
        let list = json!([
            one(
                "partial",
                "Claim of the backend: half",
                "the rest is missing"
            ),
            one(
                "derived",
                "the unit has no network",
                "an allow-list is missing"
            ),
            one("missing", "", "not shown: nobody tried"),
            one("tested", "the canary", ""),
        ]);
        let list: Vec<ProtectionView> = serde_json::from_value(list).unwrap();
        let shown = protections(&list);
        let lines: Vec<&str> = shown.lines().skip(1).collect();
        for (line, end) in lines.iter().zip([
            "  Claim of the backend: half; the rest is missing",
            "  the unit has no network; an allow-list is missing",
            "  not shown: nobody tried",
            "  the canary",
        ]) {
            assert!(line.ends_with(end), "{end}: {shown}");
        }
    }

    /// OPS-01: a sum names the backends and the time behind it, also where a
    /// part of it is missing.
    #[test]
    fn a_sum_names_its_backends_and_its_time() {
        let time = "2026-01-02T03:04:05.000Z";
        let id = "01920000-0000-7000-8000-000000000001";
        let person = |unread: Value| {
            json!({"id": id, "name": "ada", "display_name": null, "disabled_at": null,
                "roles": ["user"], "created_at": time,
                "resource_use": {"cpu": 0, "memory": 2, "processes": 3, "running": 2,
                    "source_backends": ["host", "box"], "sampled_at": time, "stale": false,
                    "unread": unread}})
        };
        let missing = json!([{"session": id, "source_backend": "box", "reason": "stale"}]);
        for (unread, more) in [
            (json!([]), String::new()),
            (missing, format!("; not measured: {id} (box, stale)")),
        ] {
            let person = person(unread);
            let source = format!("host, box, {time}{more}");
            let one = user(&serde_json::from_value(person.clone()).unwrap());
            assert!(one.contains(&format!("({source})")), "{one}");
            let list = json!({"items": [person], "next_cursor": null});
            let list = users(&serde_json::from_value(list).unwrap());
            assert!(list.ends_with(&source), "{list}");
        }
    }

    #[test]
    fn a_use_that_nobody_read_is_unknown() {
        let backend = "host";
        let read = json!({"cpu": 1250, "memory": 1_610_612_736_u64, "processes": 7,
            "source_backend": backend, "sampled_at": "2026-01-02T03:04:05.000Z", "stale": false});
        let none = json!({"cpu": "unknown", "memory": "unknown", "processes": "unknown",
            "source_backend": backend, "sampled_at": null, "stale": false, "reason": "not_running"});
        let session = |used: Value, owner: Value| {
            let id = "01920000-0000-7000-8000-000000000001";
            json!({"id": id, "handle": "kf23mq2x7dpalu4e", "owner": id, "session_type": "terminal",
                "environment": {"kind": "preset", "name": "p"}, "resource_profile": "small",
                "backend": backend, "identity_source": "host", "home": {"kind": "user"},
                "state": "running", "reason": {"code": "ready", "detail": "", "text": ""},
                "generation": 1, "intent": "none", "created_at": "2026-01-02T03:04:05.000Z",
                "state_changed_at": "2026-01-02T03:04:05.000Z", "resource_use": used, "owner_name": owner})
        };
        let list = json!({"items": [session(read, json!("ada")), session(none, json!(null))], "next_cursor": null});
        let shown = sessions(&serde_json::from_value(list).unwrap());
        let mut lines = shown.lines();
        assert!(lines.next().unwrap().ends_with("OWNER"), "{shown}");
        let (first, second) = (lines.next().unwrap(), lines.next().unwrap());
        for part in ["1.25", "1.5 GiB", "ada"] {
            assert!(first.contains(part), "{shown}");
        }
        assert_eq!(second.matches("unknown").count(), 3, "{shown}");
        assert!(second.contains("not_running"), "{shown}");
    }

    #[test]
    fn a_policy_and_its_decision_are_shown() {
        let of = |more: Value| {
            let mut all = json!({ "configured": true, "policy_digest": "sha256:00" });
            all.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            all
        };
        let view = of(json!({
            "policy_version": 1,
            "rules": [
                { "id": "all", "effect": "permit", "reason": "everybody" },
                { "id": "no", "effect": "forbid", "groups": ["guests"], "reason": "r" },
            ],
        }));
        let shown = policy(&serde_json::from_value(view).unwrap());
        for part in [
            "every launch",
            "groups=[\"guests\"]",
            "sha256:00",
            "everybody",
        ] {
            assert!(shown.contains(part), "{part}: {shown}");
        }
        let answer = of(json!({
            "effect": "deny",
            "reason_code": "policy.forbidden",
            "determining_rules": [{ "id": "no", "reason": "r" }],
            "facts": { "user": "ada" },
        }));
        let shown = decision(&serde_json::from_value(answer).unwrap());
        assert!(shown.contains("no (r)") && shown.contains("ada"), "{shown}");
        let none = json!({ "configured": false });
        let none = [
            policy(&serde_json::from_value(none.clone()).unwrap()),
            decision(&serde_json::from_value(none).unwrap()),
        ];
        assert!(none.iter().all(|t| t.contains("no launch policy")));
    }

    use serde_json::json;

    #[test]
    fn a_share_says_who_gets_in_and_until_when() {
        let user = "01920000-0000-7000-8000-000000000002";
        let grant = |more: Value| {
            let mut all = json!({
                "id": "01920000-0000-7000-8000-000000000003",
                "session": "01920000-0000-7000-8000-000000000001", "generation": 1,
                "port": 8080, "audience": "named", "created_at": "2026-01-02T03:04:05.000Z",
                "expires_at": null, "expired": false,
            });
            let all_of = all.as_object_mut().unwrap();
            all_of.extend(more.as_object().unwrap().clone());
            all
        };
        let named = grant(json!({"principals": [
            {"principal": format!("user:{user}"), "name": "bob"},
            {"principal": "group:lab", "name": "lab"}]}));
        let link = grant(json!({"audience": "public_link", "expired": true,
            "expires_at": "2026-01-02T05:04:05.000Z"}));
        let view = json!({
            "reported_at": "2026-01-02T03:04:05.000Z", "stale": true, "ceiling": "named",
            "ports": [
                {"port": 8080, "shareable": true, "audience": "named",
                 "url": "https://x-p8080.example.net/", "grants": [named, link]},
                {"path": "/run/a.sock", "shareable": false, "reason": "unix_socket",
                 "audience": "owner", "grants": []},
            ],
        });
        let shown = ports(&serde_json::from_value(view).unwrap());
        for part in [
            "https://x-p8080.example.net/",
            "named (user:bob, group:lab), until the session stops",
            "public_link, expired at 2026-01-02T05:04:05.000Z",
            "only TCP ports can be shared",
            "warning: this is the state of 2026-01-02T03:04:05.000Z",
        ] {
            assert!(shown.contains(part), "{part}: {shown}");
        }
    }

    #[test]
    fn a_session_tells_its_warnings() {
        let session_view = json!({
            "id": "01920000-0000-7000-8000-000000000001", "handle": "abcdefghijkl2345",
            "owner": "01920000-0000-7000-8000-000000000002", "session_type": "terminal",
            "environment": {"kind": "preset", "name": "python"}, "resource_profile": "small",
            "backend": "host", "identity_source": "host", "home": {"kind": "user"},
            "state": "running", "reason": {"code": "ready", "detail": "", "text": "Ready."},
            "generation": 1, "intent": "none", "created_at": "2026-01-02T03:04:05.000Z",
            "state_changed_at": "2026-01-02T03:04:05.000Z",
            "warnings": [
                {"policy_cause": "idle", "deadline": "2026-01-02T05:04:05.000Z",
                 "held_by": "cgroup_cpu", "keep_alives_left": 2},
                {"policy_cause": "idle", "deadline": "2026-01-02T05:04:05.000Z",
                 "warn_only": true, "keep_alives_left": 0},
                {"policy_cause": "lifetime", "deadline": "2026-01-02T09:04:05.000Z"},
            ],
        });
        let shown = session(&serde_json::from_value(session_view).unwrap());
        let warnings: Vec<&str> = shown.lines().rev().take(3).collect();
        assert!(
            warnings[0]
                .ends_with("longest run time at 2026-01-02T09:04:05.000Z: it is stopped then")
        );
        assert!(
            warnings[1].contains("it is not stopped, because")
                && warnings[1].contains("kept 0 more")
        );
        assert!(
            warnings[2].contains("while it is busy (cgroup_cpu)")
                && warnings[2].contains("kept 2 more")
        );
    }
}
