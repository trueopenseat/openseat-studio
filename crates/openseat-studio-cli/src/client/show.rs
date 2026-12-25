//! What a person reads. No program may read it: the form of the API is
//! there for that (CLI-03).

use crate::output::{clean, facts, opt, table};
use openseat_studio_types::api::*;
use openseat_studio_types::audit::AuditEvent;
use openseat_studio_types::launcher::Established;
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

pub fn sessions(list: &List<SessionView>) -> String {
    let headers = ["ID", "HANDLE", "TYPE", "BACKEND", "STATE", "SINCE"];
    page(list, &headers, |s| {
        vec![
            s.id.to_string(),
            s.handle.to_string(),
            s.session_type.clone(),
            s.backend.clone(),
            s.state.to_string(),
            s.state_changed_at.to_string(),
        ]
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
        ("account", opt(s.identity_name.as_ref())),
        ("generation", s.generation.to_string()),
        ("created", s.created_at.to_string()),
        ("state changed", s.state_changed_at.to_string()),
        ("last activity", opt(s.last_activity_at)),
    ]);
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

pub fn users(list: &List<UserView>) -> String {
    page(list, &["ID", "NAME", "ROLES", "DISABLED"], |u| {
        vec![
            u.id.to_string(),
            u.name.clone(),
            words(&u.roles),
            opt(u.disabled_at),
        ]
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
            let why = if good { &p.evidence } else { &p.detail };
            let state = match p.state {
                state if good => state.to_string(),
                state => format!("warning: {state}"),
            };
            vec![format!("  {}", p.name), state, why.clone()]
        })
        .collect();
    table(&["  PROTECTION", "STATE", "WHY"], &rows)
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
    use serde_json::json;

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
