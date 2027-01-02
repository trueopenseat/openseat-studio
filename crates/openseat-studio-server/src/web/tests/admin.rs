//! The pages of the administrators (AT-ADMN-01, AT-INTF-03) over the
//! stand-in for the API.

use super::{Got, World, ago, list, session};
use openseat_studio_auth::NewUser;
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::id::{AuditEventId, LoginIdentityId, RequestId, SessionId, UserId};
use openseat_studio_types::launcher::Protection;
use openseat_studio_types::session::{Reason, SessionState};
use serde_json::{Value, json};
use std::time::Duration;

const EVIL: &str = "<img src=x onerror=1>";

/// What the pages of the administrators show.
pub struct Scene {
    pub bob: UserId,
    pub identity: LoginIdentityId,
    pub sessions: Vec<Value>,
    pub event: AuditEventId,
}

fn used(cpu: Value, memory: Value, processes: Value, more: Value) -> Value {
    let mut all = json!({"cpu": cpu, "memory": memory, "processes": processes,
        "source_backend": "host", "sampled_at": ago(12), "stale": false});
    let more = more.as_object().unwrap().clone();
    all.as_object_mut().unwrap().extend(more);
    all
}

fn unknown(more: Value) -> Value {
    used(json!("unknown"), json!("unknown"), json!("unknown"), more)
}

fn protections(partial: &[(Protection, &str)], evidence: &str) -> Value {
    let one = |p: &Protection| {
        let weak = partial.iter().find(|(name, _)| name == p);
        match (weak, p) {
            (Some((_, why)), _) => {
                json!({"name": p, "state": "partial", "evidence": evidence, "checked_at": ago(7200), "detail": why})
            }
            (None, Protection::NetworkPolicy) => {
                json!({"name": p, "state": "missing", "evidence": "", "checked_at": null, "detail": "not shown: no rule was tried"})
            }
            (None, Protection::ResourceLimits) => {
                json!({"name": p, "state": "derived", "evidence": evidence, "checked_at": null, "detail": ""})
            }
            _ => {
                json!({"name": p, "state": "tested", "evidence": evidence, "checked_at": ago(7200), "detail": ""})
            }
        }
    };
    Protection::ALL.iter().map(one).collect()
}

/// Puts everything there that an administrator can look at.
pub fn scene(world: &World) -> Scene {
    let (bob, identity) = (UserId::new(), LoginIdentityId::new());
    let mut sessions = Vec::new();
    for (handle, kind, state, reason, owner, name, use_) in [
        (
            "kf23mq2x7dpalu4e",
            "code-server",
            SessionState::Running,
            Reason::Ready,
            bob,
            json!("bob"),
            used(json!(1250), json!(1_610_612_736_u64), json!(37), json!({})),
        ),
        (
            "w2c6hn5t4rbeyo3s",
            "terminal",
            SessionState::Running,
            Reason::Ready,
            bob,
            json!("bob"),
            unknown(json!({"sampled_at": ago(600), "stale": true, "reason": "stale"})),
        ),
        (
            "p7x4vd2k3mqsti5z",
            "terminal",
            SessionState::Running,
            Reason::Ready,
            world.ana,
            json!("adm"),
            unknown(
                json!({"source_backend": "cluster", "sampled_at": null, "reason": "no_readback"}),
            ),
        ),
        (
            "h5t2ye6c6wnfad3u",
            "code-server",
            SessionState::Stopped,
            Reason::Stopped,
            UserId::new(),
            json!(null),
            unknown(json!({"sampled_at": null, "reason": "not_running"})),
        ),
        (
            "b4r3zk7m4xguei2o",
            "terminal",
            SessionState::Deleting,
            Reason::DeleteRequested,
            bob,
            json!("bob"),
            unknown(json!({"sampled_at": null, "reason": "not_running"})),
        ),
    ] {
        let mut one = session(owner, handle, kind, state, reason);
        one["owner_name"] = name;
        one["resource_use"] = use_;
        world.add(&one);
        sessions.push(one);
    }
    let api = &world.api;
    api.put("GET /api/v1/sessions", 200, list(&sessions));
    let user = |id: UserId, name: &str, more: Value| {
        let mut user = json!({"id": id, "name": name, "display_name": null, "disabled_at": null,
            "roles": ["user"], "created_at": ago(9_000_000)});
        let more = more.as_object().unwrap().clone();
        user.as_object_mut().unwrap().extend(more);
        user
    };
    let of_bob = user(
        bob,
        "bob",
        json!({"display_name": "Bob Berg",
            "login_identities": [
                {"id": identity, "method": "local", "account_key": "bob"},
                {"id": LoginIdentityId::new(), "method": "oidc", "account_key": "https://id.example.org 4711"},
            ],
            "identity_pins": [{"backend": "host", "uid": 1007, "gid": 1007, "name": "bob", "source": "host", "pinned_at": ago(900_000)}],
            "resource_use": {"cpu": "unknown", "memory": "unknown", "processes": "unknown", "running": 2,
                "source_backends": ["host"], "sampled_at": ago(600), "stale": true,
                "unread": [{"session": sessions[1]["id"], "source_backend": "host", "reason": "stale"}]},
        }),
    );
    let none = json!({"cpu": "unknown", "memory": "unknown", "processes": "unknown", "running": 0,
        "source_backends": [], "sampled_at": null, "stale": false, "reason": "not_running"});
    let whole = json!({"cpu": 80, "memory": 340 << 20, "processes": 12, "running": 1,
        "source_backends": ["host"], "sampled_at": ago(12), "stale": false});
    let users = [
        user(
            world.ana,
            "adm",
            json!({"roles": ["user", "administrator"], "resource_use": whole}),
        ),
        of_bob.clone(),
        user(
            UserId::new(),
            "carla",
            json!({"disabled_at": ago(400_000), "display_name": EVIL, "resource_use": none}),
        ),
    ];
    api.put("GET /api/v1/users", 200, list(users));
    api.put(&format!("GET /api/v1/users/{bob}"), 200, of_bob);
    api.put(
        "GET /api/v1/tokens",
        200,
        list([
            json!({"id": "AAAAAAAA", "owner": bob, "label": "laptop", "scopes": ["read", "session"], "created_at": ago(90_000),
                "expires_at": ago(-900_000), "last_used_at": ago(70), "revoked_at": null}),
            json!({"id": "BBBBBBBB", "owner": bob, "label": "old", "scopes": ["read"], "created_at": ago(900_000),
                "expires_at": ago(1000), "last_used_at": null, "revoked_at": ago(5000)}),
        ]),
    );
    api.put(
        "GET /api/v1/policy",
        200,
        json!({"configured": true, "policy_version": 3, "policy_digest": format!("sha256:{}", "a".repeat(64)),
            "rules": [
                {"id": "staff-may-start", "effect": "permit", "reason": "Staff may use the small profile.", "groups": ["staff"], "resource_profile": ["small"]},
                {"id": "no-large", "effect": "forbid", "reason": "Large sessions are for the lab."},
            ]}),
    );
    api.put(
        "POST /api/v1/policy/explain",
        200,
        json!({"configured": true, "effect": "deny", "reason_code": "policy.forbidden",
            "determining_rules": [{"id": "no-large", "reason": "Large sessions are for the lab."}],
            "facts": {"user": "bob", "groups": [], "roles": ["user"], "profile_processes": 512, "profile_cpu": null},
            "policy_digest": format!("sha256:{}", "a".repeat(64))}),
    );
    let evidence =
        "the canary at 2027-01-04T08:00:00.000Z: nothing of the other account could be read";
    api.put(
        "GET /api/v1/admin/backends",
        200,
        list([
            json!({"backend": "host", "kind": "systemd", "available": true, "protections": protections(&[], evidence)}),
            json!({"backend": "cluster", "kind": "external", "available": false,
                "protections": protections(&[(Protection::PeerIsolation, "the rules stand and nobody has tried them")], "Claim of the backend: it says so")}),
        ]),
    );
    api.put(
        "GET /api/v1/admin/session-types/jupyterlab/status",
        200,
        json!({"session_type": "jupyterlab", "enabled": false, "backends": [{"backend": "host", "available": false,
            "protections": protections(&[(Protection::PrivateListener, "the product also listens on the loopback")], evidence)}]}),
    );
    let event = AuditEventId::new();
    let audit = |id: AuditEventId,
                 seq: u32,
                 kind: &str,
                 subject: Value,
                 outcome: &str,
                 more: Value| {
        let mut event = json!({"id": id, "seq": seq, "created_at": ago(i64::from(100 * (50 - seq))), "kind": kind,
            "actor": {"kind": "user", "id": bob}, "subject": subject, "outcome": outcome, "reason": null,
            "request_id": RequestId::new(), "source_addr": "192.0.2.7", "detail": {}});
        let more = more.as_object().unwrap().clone();
        event.as_object_mut().unwrap().extend(more);
        event
    };
    let decided = audit(
        event,
        41,
        "policy.decided",
        json!({"kind": "user", "id": bob}),
        "denied",
        json!({"reason": "policy.denied", "detail": {"effect": "deny", "determining_rules": ["no-large"],
            "policy_digest": format!("sha256:{}", "b".repeat(64)), "note": EVIL}}),
    );
    api.put(
        &format!("GET /api/v1/audit-events/{event}"),
        200,
        decided.clone(),
    );
    api.put(
        "GET /api/v1/audit-events",
        200,
        json!({"items": [
            audit(AuditEventId::new(), 42, "session.stopped", json!({"kind": "session", "id": sessions[0]["id"]}), "success",
                json!({"actor": {"kind": "user", "id": world.ana}})),
            decided,
            audit(AuditEventId::new(), 40, "session.lost", json!({"kind": "session", "id": sessions[1]["id"]}), "failed",
                json!({"actor": {"kind": "system", "id": null}, "reason": "object_missing"})),
        ], "next_cursor": "40"}),
    );
    api.put(
        "GET /api/v1/admin/store",
        200,
        json!({"kind": "sqlite", "schema_version": 14, "binary_schema_version": 14, "min_binary_version": "0.5.0",
            "lease_holder": "01920000-0000-7000-8000-000000000002", "lease_epoch": 7, "lease_expires_at": ago(-20),
            "pending_migrations": [], "drain_opened_at": null, "max_connections_used": false}),
    );
    api.put(
        "GET /api/v1/admin/orphans",
        200,
        json!({"items": [{"backend": "host", "object": "openseat-studio-s-aaaabbbbccccdddd-g2.service", "session_id": null,
            "first_seen_at": ago(4000), "removable_at": null}], "foreign": [{"backend": "host", "count": 2}]}),
    );
    api.put(
        "GET /api/v1/admin/backup",
        200,
        json!({"backup": {"created_at": ago(7200), "store_kind": "sqlite", "schema_version": 14,
            "manifest_checksum": "c".repeat(64), "age_seconds": 7200, "verified": true}}),
    );
    api.put(
        "GET /api/v1/admin/telemetry",
        200,
        json!({"endpoint_set": true, "protocol": "grpc", "semantic_conventions": "1.42.0",
            "last_export_at": ago(40), "last_export_error": null}),
    );
    api.put(
        "GET /api/v1/admin/offline",
        200,
        json!({"items": [
            {"kind": "image", "artefact": "registry.example.org/ide", "digest": format!("sha256:{}", "d".repeat(64)),
                "mirror": "registry.example.org", "present": "false"},
            {"kind": "extension", "artefact": "redhat.yaml@1.15.0", "digest": null,
                "mirror": "https://gallery.example.org", "present": "false"},
        ], "problem": null, "checked_at": ago(0)}),
    );
    Scene {
        bob,
        identity,
        sessions,
        event,
    }
}

/// An administrator who signed in just now.
async fn administrator() -> (World, Scene) {
    let world = World::new().await;
    let new = NewUser {
        administrator: true,
        ..NewUser::local("adm")
    };
    let world = world.person(new).await;
    let scene = scene(&world);
    (world, scene)
}

/// The same after so long that a change needs another sign-in.
async fn stale() -> (World, Scene) {
    let (world, scene) = administrator().await;
    world.clock.advance(Duration::from_secs(301));
    (world, scene)
}

fn id(session: &Value) -> &str {
    session["id"].as_str().unwrap()
}

/// The part of a page between two words.
fn between<'a>(got: &'a Got, from: &str, to: &str) -> &'a str {
    let rest = got
        .text
        .split_once(from)
        .unwrap_or_else(|| panic!("no {from}"))
        .1;
    rest.split_once(to).unwrap_or_else(|| panic!("no {to}")).0
}

fn row<'a>(got: &'a Got, id: &str) -> &'a str {
    let rows = got.text.split("<tr>");
    let found = rows.filter(|row| row.contains(&format!("/{id}\">"))).last();
    found.unwrap_or_else(|| panic!("no row of {id}"))
}

const PAGES: [&str; 8] = [
    "/admin/users",
    "/admin/sessions",
    "/admin/policy",
    "/admin/session-types",
    "/admin/session-types?type=jupyterlab",
    "/admin/audit",
    "/admin/audit?export=1",
    "/admin/operations",
];

#[tokio::test]
async fn at_intf_03_1_nobody_else_sees_or_guesses_anything() {
    let (world, scene) = administrator().await;
    world.is_me("ana", false);
    let known = format!("/admin/sessions/{}", id(&scene.sessions[0]));
    let mut seen = Vec::new();
    for path in PAGES.map(str::to_owned).into_iter().chain([
        known,
        format!("/admin/sessions/{}", SessionId::new()),
        "/admin/sessions/nothing".to_owned(),
        format!("/admin/users/{}", scene.bob),
        format!("/admin/users/{}", UserId::new()),
        "/admin/users/nothing".to_owned(),
        format!("/admin/audit/{}", scene.event),
        "/admin/audit/nothing".to_owned(),
    ]) {
        let got = world.page(&path).await;
        assert_eq!(got.status, 403, "{path}");
        got.has(&["access.denied"]);
        got.lacks(&["bob", "Bob Berg", "/admin/"]);
        // The id of the request is the one part that differs.
        let main = between(&got, "<main", "</main>").to_owned();
        let main: String = main.split("<code>01").next().unwrap().to_owned();
        seen.push(main);
    }
    assert!(seen.windows(2).all(|two| two[0] == two[1]));
    world.page("/").await.lacks(&["/admin"]);

    // Who is not signed in gets the sign-in.
    let mut stranger = world.stranger();
    stranger.cookie = "d".repeat(43);
    let expired = Error::of(ErrorCode::AuthSessionExpired);
    stranger.api.refuse("GET /api/v1/me", &expired);
    for path in PAGES {
        assert_eq!(stranger.page(path).await.location(), "/auth/sign-in");
    }
}

#[tokio::test]
async fn at_intf_03_1_the_list_of_users() {
    let (world, scene) = administrator().await;
    let got = world.page("/admin/users").await;
    got.has(&[
        r#"href="/admin/users" aria-current="page""#,
        "Bob Berg",
        "&lt;img src=x",
        r#"action="/api/v1/users""#,
        "_idempotency_key",
        r#"name="administrator" value="true""#,
    ]);
    got.lacks(&["<img"]);
    let bob = row(&got, &scene.bob.to_string());
    let missing = id(&scene.sessions[1]);
    for word in [
        "unknown",
        "1 of 2 not measured",
        missing,
        "measured too long ago",
    ] {
        assert!(bob.contains(word), "{word}: {bob}");
    }
    let adm = row(&got, &world.ana.to_string());
    for word in ["administrator", "0.08", "340 MiB", ">12<"] {
        assert!(adm.contains(word), "{word}: {adm}");
    }
    let carla = got.text.split("carla").nth(1).unwrap();
    assert!(carla.contains("disabled") && carla.contains("nothing runs"));

    // The filter goes to the API as it is, and stays in the links.
    world.api.put(
        "GET /api/v1/users",
        200,
        json!({"items": [], "next_cursor": "b&c"}),
    );
    let got = world
        .page("/admin/users?name=b%26&disabled=true&else=1")
        .await;
    got.has(&[
        "No person fits",
        r#"value="b&amp;""#,
        r#"<option value="true" selected>"#,
        "/admin/users?name=b%26&amp;disabled=true&amp;cursor=b%26c",
    ]);

    // The role with the creation needs a fresh sign-in, the rest does not.
    let (world, _) = stale().await;
    let got = world.page("/admin/users").await;
    got.has(&[r#"action="/api/v1/users""#, "/auth/sign-in?again=1"]);
    got.lacks(&[r#"name="administrator""#]);
}

#[tokio::test]
async fn at_intf_03_1_a_change_asks_first_and_names_the_person() {
    let (world, scene) = administrator().await;
    let here = format!("/admin/users/{}", scene.bob);
    let api = format!("/api/v1/users/{}", scene.bob);
    let got = world.page(&here).await;
    got.has(&[
        "Bob Berg",
        "https://id.example.org 4711",
        "uid 1007",
        "laptop",
        "last used <time",
        "1 minute ago",
        &format!(r#"/admin/sessions?owner={}"#, scene.bob),
        r#"name="display_name" value="Bob Berg""#,
    ]);
    got.lacks(&["again=1", "confirm=revoke&amp;of=BBBBBBBB"]);
    let unlink = format!("unlink&of={}", scene.identity);
    let identity = format!("{api}/login-identities/{}", scene.identity);
    for (step, action, method) in [
        ("disable", format!("{api}/disable"), None),
        ("enable", format!("{api}/enable"), None),
        (
            "grant-role",
            format!("{api}/roles/administrator"),
            Some("PUT"),
        ),
        (
            "remove-role",
            format!("{api}/roles/administrator"),
            Some("DELETE"),
        ),
        (
            "sign-out",
            format!("{api}/sign-in-sessions"),
            Some("DELETE"),
        ),
        ("password", format!("{api}/password-reset"), None),
        (&unlink, identity, Some("DELETE")),
        (
            "clear-pin&of=host",
            format!("{api}/identity-pins/host/clear"),
            None,
        ),
        (
            "revoke&of=AAAAAAAA",
            "/api/v1/tokens/AAAAAAAA".to_owned(),
            Some("DELETE"),
        ),
        ("delete", api.clone(), Some("DELETE")),
    ] {
        let got = world.page(&format!("{here}?confirm={step}")).await;
        assert_eq!(got.status, 200, "{step}: {}", got.text);
        got.has(&["<strong>", "bob", &format!(r#"action="{action}""#)]);
        match method {
            Some(method) => got.has(&[&format!(r#"name="_method" value="{method}""#)]),
            None => got.lacks(&["_method"]),
        }
        got.has(&[&format!(r#"href="{here}">Cancel"#)]);
    }
    let delete = world.page(&format!("{here}?confirm=delete")).await;
    delete.has(&["home cleanup", "<strong>pending</strong>"]);
    let pin = world
        .page(&format!("{here}?confirm=clear-pin&of=host"))
        .await;
    pin.has(&[r#"name="reason" required"#]);
    for wrong in ["nothing", "unlink&of=x", "clear-pin&of=x", "revoke&of=x"] {
        let got = world.page(&format!("{here}?confirm={wrong}")).await;
        assert!(
            matches!(got.status, 400 | 403 | 422),
            "{wrong}: {}",
            got.status
        );
    }
    assert!(world.api.changes().is_empty());
}

/// A person without any trace on a backend leaves nothing to clean up.
#[tokio::test]
async fn a_deletion_names_the_state_that_it_starts() {
    let (world, scene) = administrator().await;
    let bare = json!({"id": scene.bob, "name": "bob", "display_name": null, "disabled_at": null,
        "roles": ["user"], "created_at": ago(10)});
    let path = format!("GET /api/v1/users/{}", scene.bob);
    world.api.put(&path, 200, bare);
    let ask = format!("/admin/users/{}?confirm=delete", scene.bob);
    world.page(&ask).await.has(&["<strong>pending</strong>"]);
    let none: [Value; 0] = [];
    world.api.put("GET /api/v1/sessions", 200, list(none));
    world.page(&ask).await.has(&["<strong>complete</strong>"]);
}

#[tokio::test]
async fn at_intf_03_1_a_new_sign_in_is_asked_for_before_the_change() {
    let (world, scene) = stale().await;
    let here = format!("/admin/users/{}", scene.bob);
    let got = world.page(&here).await;
    got.has(&["/auth/sign-in?again=1", "last five minutes"]);
    got.lacks(&[r#"name="display_name""#]);
    for step in [
        "disable",
        "enable",
        "grant-role",
        "remove-role",
        "sign-out",
        "password",
        "clear-pin&of=host",
        "delete",
    ] {
        let got = world.page(&format!("{here}?confirm={step}")).await;
        assert_eq!(got.location(), "/auth/sign-in?again=1", "{step}");
    }
    // This one needs none.
    let revoke = world
        .page(&format!("{here}?confirm=revoke&of=AAAAAAAA"))
        .await;
    assert_eq!(revoke.status, 200);
    let session = id(&scene.sessions[4]);
    let force = format!("/admin/sessions/{session}?confirm=force-delete");
    assert_eq!(world.page(&force).await.location(), "/auth/sign-in?again=1");
}

#[tokio::test]
async fn at_intf_03_1_a_change_leads_back_to_the_person() {
    let (world, scene) = administrator().await;
    let here = format!("/admin/users/{}", scene.bob);
    let api = format!("/api/v1/users/{}", scene.bob);
    let user = json!({"id": scene.bob, "name": "bob", "display_name": null, "disabled_at": null,
        "roles": ["user"], "created_at": ago(10)});
    world
        .api
        .put(&format!("POST {api}/disable"), 200, user.clone());
    let from = format!("{here}?confirm=disable");
    let got = world.form(&from, &format!("{api}/disable"), &[]).await;
    assert_eq!(got.location(), here);
    world
        .api
        .put("DELETE /api/v1/tokens/AAAAAAAA", 204, json!(null));
    let from = format!("{here}?confirm=revoke&of=AAAAAAAA");
    let got = world
        .form(&from, "/api/v1/tokens/AAAAAAAA", &[("_method", "DELETE")])
        .await;
    assert_eq!(got.location(), here);
    // An empty name takes the name away.
    world.api.put(&format!("PATCH {api}"), 200, user);
    let members = [("_method", "PATCH"), ("display_name", "")];
    let got = world.form(&here, &api, &members).await;
    assert_eq!(got.location(), here);
    let asked = world.api.changes();
    assert_eq!(asked.last().unwrap().body, json!({}));
    world.api.put(&format!("DELETE {api}"), 204, json!(null));
    let from = format!("{here}?confirm=delete");
    let got = world.form(&from, &api, &[("_method", "DELETE")]).await;
    assert_eq!(got.location(), "/admin/users");
}

#[tokio::test]
async fn at_intf_03_2_sessions_show_their_use_as_it_was_read() {
    let (world, scene) = administrator().await;
    let got = world.page("/admin/sessions").await;
    let row = |n: usize| row(&got, id(&scene.sessions[n]));
    for (n, words) in [
        (
            0,
            &[
                "1.25",
                "1.5 GiB",
                ">37<",
                "host, <time",
                "just now",
                "/stop",
                ">bob</a>",
            ][..],
        ),
        (
            1,
            &[
                "unknown",
                "host, <time",
                "10 minutes ago",
                "too old to go by",
            ],
        ),
        (2, &["unknown", "cluster", "does not report use"]),
        (3, &["unknown", "not running", "a deleted user"]),
    ] {
        for word in words {
            assert!(row(n).contains(word), "{n} {word}: {}", row(n));
        }
    }
    for n in 1..4 {
        assert_eq!(row(n).matches(">unknown<").count(), 3);
        assert!(!row(n).contains(">0<") && !row(n).contains(">0.00<"));
    }
    // A host can give some numbers and never the others.
    let mut one = scene.sessions[0].clone();
    one["resource_use"] = used(
        json!(1250),
        json!("unknown"),
        json!(37),
        json!({"reason": "no_readback"}),
    );
    let path = format!("/admin/sessions/{}", id(&one));
    world.add(&one);
    let page = world.page(&path).await;
    page.has(&["1.25", "host, <time", "does not report every number"]);
    page.lacks(&["measured yet"]);
    // Nothing leads into a session, and a visit is not repeated by itself.
    got.lacks(&["/open?host=", "data-live", "/resume"]);
    got.has(&[&format!(
        "/admin/sessions/{}?confirm=delete",
        id(&scene.sessions[0])
    )]);
}

#[tokio::test]
async fn sessions_are_found_by_the_name_of_their_owner() {
    let (world, scene) = administrator().await;
    let bob = world
        .page("/admin/sessions?owner=bob&state=running&backend=away")
        .await;
    bob.has(&[
        r#"name="owner" value="bob""#,
        r#"<option value="running" selected>"#,
        // It is not set up any more, and the form still says what is shown.
        r#"<option value="away" selected>"#,
    ]);
    let none: [Value; 0] = [];
    world.api.put("GET /api/v1/users", 200, list(none));
    let nobody = world.page("/admin/sessions?owner=nobody").await;
    nobody.has(&["No session fits"]);
    nobody.lacks(&[id(&scene.sessions[0])]);
}

#[tokio::test]
async fn at_intf_03_2_a_session_shows_no_content() {
    let (world, scene) = administrator().await;
    let one = id(&scene.sessions[0]);
    let here = format!("/admin/sessions/{one}");
    let got = world.page(&here).await;
    got.has(&[
        "?log=startup",
        "?log=agent",
        "&lt;b&gt;",
        "1.5 GiB",
        &format!("/admin/users/{}", scene.bob),
        "?confirm=revoke-agent",
    ]);
    got.lacks(&[
        "runtime",
        "/open?host=",
        "/ports",
        "data-live",
        "force-delete",
    ]);
    let output = world.page(&format!("{here}?log=runtime")).await;
    assert!(output.status >= 400);
    let revoke = world.page(&format!("{here}?confirm=revoke-agent")).await;
    revoke.has(&["kf23mq2x7dpalu4e", "/agent/revoke", "can resume it"]);
    let delete = world.page(&format!("{here}?confirm=delete")).await;
    delete.has(&["kf23mq2x7dpalu4e", "bob", r#"value="DELETE""#]);
    // By force only where a deletion hangs.
    let hangs = id(&scene.sessions[4]);
    let got = world.page(&format!("/admin/sessions/{hangs}")).await;
    got.has(&["?confirm=force-delete"]);
    let ask = world
        .page(&format!("/admin/sessions/{hangs}?confirm=force-delete"))
        .await;
    ask.has(&[
        "b4r3zk7m4xguei2o",
        &format!("/api/v1/sessions/{hangs}/force-delete"),
    ]);
    world.api.put(
        &format!("POST /api/v1/sessions/{hangs}/force-delete"),
        200,
        scene.sessions[4].clone(),
    );
    let from = format!("/admin/sessions/{hangs}?confirm=force-delete");
    let path = format!("/api/v1/sessions/{hangs}/force-delete");
    assert_eq!(
        world.form(&from, &path, &[]).await.location(),
        "/admin/sessions"
    );
}

#[tokio::test]
async fn at_intf_03_3_the_policy_is_shown_and_asked() {
    let (world, _) = administrator().await;
    let got = world.page("/admin/policy").await;
    got.has(&[
        "staff-may-start",
        "Large sessions are for the lab.",
        "SHA-256",
        &format!("sha256:{}", "a".repeat(64)),
        r#"action="/api/v1/policy/explain""#,
    ]);
    // The question is the only form about the policy.
    assert_eq!(got.text.matches("/api/v1/policy").count(), 1);
    let members = [
        ("user", "bob"),
        ("environment.kind", "preset"),
        ("environment.name", "python"),
        ("session_type", ""),
    ];
    let got = world
        .form("/admin/policy", "/api/v1/policy/explain", &members)
        .await;
    assert_eq!(got.status, 200);
    got.has(&[
        "deny",
        "policy.forbidden",
        "no-large",
        "Large sessions are for the lab.",
        "SHA-256",
        "<dt>groups</dt><dd>none</dd>",
        "Nothing was started",
    ]);
    let asked = world.api.changes();
    assert_eq!(
        asked.last().unwrap().body,
        json!({"user": "bob", "environment": {"kind": "preset", "name": "python"}})
    );

    let none = json!({"configured": false});
    world.api.put("GET /api/v1/policy", 200, none.clone());
    world.api.put("POST /api/v1/policy/explain", 200, none);
    let got = world.page("/admin/policy").await;
    got.has(&["No policy is present", "/api/v1/policy/explain"]);
    let got = world
        .form("/admin/policy", "/api/v1/policy/explain", &members)
        .await;
    got.has(&["No policy is present"]);
    got.lacks(&["sha256:", "deny"]);
}

#[tokio::test]
async fn at_intf_03_3_protections_stand_as_they_were_earned() {
    let (world, _) = administrator().await;
    let got = world.page("/admin/session-types").await;
    let host = between(&got, "<h2>host</h2>", "</section>");
    let order: Vec<usize> = Protection::ALL
        .iter()
        .map(|p| host.find(&format!("<code>{}</code>", p.as_str())).unwrap())
        .collect();
    assert!(order.len() == 9 && order.is_sorted());
    for word in [
        "tested",
        "derived",
        "missing",
        "not shown: no rule was tried",
        "unchecked",
        "2 hours ago",
    ] {
        assert!(host.contains(word), "{word}");
    }
    assert!(!host.contains("Claim"));
    let away = between(&got, "<h2>cluster</h2>", "</section>");
    for word in [
        "Claim of the backend:",
        ">partial<",
        "Warning: the rules stand",
        "not available",
    ] {
        assert!(away.contains(word), "{word}");
    }
    let one = world.page("/admin/session-types?type=jupyterlab").await;
    one.has(&[
        ">partial<",
        "Warning: the product also listens on the loopback",
        r#"class="note""#,
        "does not enable it",
    ]);
}

#[tokio::test]
async fn at_intf_03_4_the_log_is_read_and_exported() {
    let (world, scene) = administrator().await;
    let got = world.page("/admin/audit").await;
    got.has(&[
        "policy.decided",
        ">you<",
        &format!("/admin/audit/{}", scene.event),
        &format!("/admin/sessions/{}", id(&scene.sessions[0])),
        "/admin/audit?cursor=40",
    ]);
    let query = "since=2027-01-01&until=2027-01-03&outcome=denied&actor=adm&reason=";
    let got = world.page(&format!("/admin/audit?{query}&export=1")).await;
    // The range is named, and only what was asked for goes along.
    got.has(&[
        "<dt>From the day</dt><dd>2027-01-01</dd>",
        "<dt>To the day</dt><dd>2027-01-03</dd>",
        r#"method="get" action="/api/v1/audit-events/export""#,
        r#"name="since" value="2027-01-01T00:00:00.000Z""#,
        r#"name="until" value="2027-01-04T00:00:00.000Z""#,
        r#"name="outcome" value="denied""#,
        &format!(r#"name="actor" value="{}""#, scene.last(&world)),
    ]);
    got.lacks(&[r#"name="reason""#, r#"name="kind""#]);
    let got = world.page("/admin/audit?export=1").await;
    got.has(&["The whole log"]);
    let wrong = world.page("/admin/audit?since=yesterday").await;
    assert!(wrong.status >= 400);

    let one = world.page(&format!("/admin/audit/{}", scene.event)).await;
    one.has(&[
        "another policy than the one that is loaded now",
        "no-large",
        "&lt;img src=x",
        "192.0.2.7",
    ]);
    one.lacks(&["<img"]);
}

impl Scene {
    /// The stand-in gives every search the same list, and the page takes the
    /// one entry that a real search gives.
    fn last(&self, world: &World) -> String {
        let answers = world.api.answers.lock().unwrap();
        let users = &answers["GET /api/v1/users"].1["items"];
        users[2]["id"].as_str().unwrap().to_owned()
    }
}

#[tokio::test]
async fn at_intf_03_4_the_operations_are_read_only() {
    let (world, _) = administrator().await;
    let got = world.page("/admin/operations").await;
    got.has(&[
        "sqlite",
        "Pending migrations",
        "openseat-studio-s-aaaabbbbccccdddd-g2.service",
        "First seen",
        // AT-DEPL-07-3: what is missing, its digest and its mirror.
        "<caption>Artefacts</caption>",
        "registry.example.org/ide",
        &"d".repeat(64),
        "redhat.yaml@1.15.0",
        "https://gallery.example.org",
        "Last export",
        &"c".repeat(64),
    ]);
    assert_eq!(got.text.matches("Of this installation").count(), 1);
    // The one form of the page is the sign-out.
    assert_eq!(got.text.matches("<form").count(), 1);
    // A list with nothing in it has the same name.
    let none = json!({"items": [], "problem": null, "checked_at": ago(0)});
    world.api.put("GET /api/v1/admin/offline", 200, none);
    let none = json!({"items": [], "foreign": []});
    world.api.put("GET /api/v1/admin/orphans", 200, none);
    world.page("/admin/operations").await.has(&[
        "<dt>Artefacts</dt><dd>none</dd>",
        "<dt>Of this installation</dt><dd>none</dd>",
        "<dt>Of other installations</dt><dd>none</dd>",
    ]);
    scene(&world);
    // What cannot be read takes nothing else with it.
    let error = Error::of(ErrorCode::StoreUnavailable);
    world.api.refuse("GET /api/v1/admin/store", &error);
    let got = world.page("/admin/operations").await;
    assert_eq!(got.status, 200);
    got.has(&["store.unavailable", "First seen"]);
}

/// Every page stands alone, as those of everybody.
#[tokio::test]
async fn each_page_has_its_labels_and_nothing_inline() {
    let (world, scene) = administrator().await;
    let more = [
        format!("/admin/users/{}", scene.bob),
        format!("/admin/users/{}?confirm=clear-pin&of=host", scene.bob),
        format!("/admin/sessions/{}", id(&scene.sessions[0])),
        format!("/admin/audit/{}", scene.event),
    ];
    for path in PAGES.map(str::to_owned).into_iter().chain(more) {
        let got = world.page(&path).await;
        assert_eq!(got.status, 200, "{path}: {}", got.text);
        super::stands_alone(&got, &path);
    }
}
