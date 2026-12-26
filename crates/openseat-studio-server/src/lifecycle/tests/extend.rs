//! What the operator adds to a start: a policy, and a type with a script.

use super::*;
use crate::script::Scripts;
use openseat_studio_proxy::Resume;
use openseat_studio_types::scripted::{Context, Returned};
use openseat_studio_types::session_type::BUILT_IN;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;

/// Every script returns what stands in this file, and each run is a byte in
/// the one beside it.
pub(super) struct Answer(pub(super) PathBuf);

impl Scripts for Answer {
    fn plan<'a>(&'a self, _: &'a str, _: &'a str, _: Context) -> BoxFuture<'a, Result<Returned>> {
        let runs = self.0.with_extension("runs");
        let before = std::fs::read(&runs).unwrap_or_default();
        std::fs::write(&runs, [&before[..], b"x"].concat()).unwrap();
        let answer = std::fs::read(&self.0).unwrap();
        Box::pin(async move { Ok(serde_json::from_slice(&answer).unwrap()) })
    }
}

fn policy(rules: &[(&str, &str, &str)]) -> String {
    let rules: String = rules
        .iter()
        .map(|(id, effect, fields)| {
            format!("[[policy.rules]]\nid = \"{id}\"\neffect = \"{effect}\"\nreason = \"the reason of {id}\"\n{fields}\n")
        })
        .collect();
    format!("[policy]\npolicy_version = 1\n{rules}")
}

/// The policy as a changed file has it, for the next start of the server.
fn adopt(world: &mut World, text: &str) {
    let mut config = (*world.config).clone();
    let read = Config::parse(&format!("{CONFIG}{text}")).unwrap();
    config.policy = read.policy;
    world.config = Arc::new(config);
}

async fn decided(world: &World) -> Vec<(Outcome, Option<String>, Value)> {
    let events = world.events(AuditKind::PolicyDecided).await.into_iter();
    events
        .map(|e| {
            let detail = json!([
                e.detail["effect"],
                e.detail["reason_code"],
                e.detail["determining_rules"]
            ]);
            assert!(
                e.detail["policy_digest"]
                    .as_str()
                    .unwrap()
                    .starts_with("sha256:")
            );
            assert_eq!(e.detail.len(), 4, "{:?}", e.detail);
            (e.outcome, e.subject.id, detail)
        })
        .collect()
}

/// AT-EXTN-04-2, AT-EXTN-04-5: a permit goes with its launch, a denial makes
/// nothing, and the person learns only that there is a policy.
#[tokio::test]
async fn the_policy_decides_a_launch_last() {
    let world = World::with(&policy(&[
        ("ana", "permit", "user = \"ana\""),
        ("all", "permit", ""),
        ("adm", "forbid", "roles = \"administrator\""),
    ]))
    .await;
    let session = world.start().await;
    let permit = json!(["permit", "policy.permitted", ["ana", "all"]]);
    assert_eq!(
        decided(&world).await,
        [(Outcome::Success, Some(session.id.to_string()), permit)]
    );

    let started = world.life.start(&world.adm, request(), None, origin());
    let error = started.await.unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyDenied);
    assert_eq!(
        json!(error.detail),
        json!({"reason_code": "policy.forbidden"})
    );
    assert!(!error.message.contains("adm") && !error.message.contains("reason of"));
    assert_eq!(world.sessions().await.len(), 1);
    let (outcome, subject, detail) = decided(&world).await.remove(1);
    assert_eq!((outcome, subject), (Outcome::Denied, None));
    assert_eq!(detail, json!(["deny", "policy.forbidden", ["adm"]]));
    let launched = world.events(AuditKind::SessionLaunched).await;
    assert_eq!(launched[1].outcome, Outcome::Denied);
    assert_eq!(launched[1].reason.as_deref(), Some("policy.denied"));

    // What another check refuses is not decided at all.
    let mut other = request();
    other.session_type = Some("nothing".into());
    let error = world.life.start(&world.ana, other, None, origin()).await;
    assert_eq!(error.unwrap_err().code, ErrorCode::SessionTypeUnknown);
    assert_eq!(decided(&world).await.len(), 2);
}

/// POLC-02: without a policy nothing is decided and nothing is written.
#[tokio::test]
async fn no_policy_changes_nothing() {
    let world = World::new().await;
    world.start().await;
    assert_eq!(decided(&world).await, []);
}

/// AT-EXTN-04-3: an empty policy and one of an unknown version deny all.
#[tokio::test]
async fn what_cannot_be_decided_is_denied() {
    for (text, reason) in [
        ("[policy]\npolicy_version = 1\n", "policy.no_permit"),
        (
            &*policy(&[("all", "permit", "")]).replace("version = 1", "version = 9"),
            "policy.error",
        ),
    ] {
        let world = World::with(text).await;
        let started = world.life.start(&world.ana, request(), None, origin());
        let error = started.await.unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyDenied);
        assert_eq!(error.detail["reason_code"], reason);
        assert_eq!(decided(&world).await[0].2, json!(["deny", reason, []]));
        assert!(world.sessions().await.is_empty());
        assert_eq!(world.count("start"), 0);
    }
}

/// POLC-03: a permit whose launch the store refused afterwards is still told.
#[tokio::test]
async fn a_permit_stands_when_a_later_check_refuses() {
    let world = World::with(&policy(&[("all", "permit", "")])).await;
    let ended = world.store.end_sign_in(
        world.ana.caller.user,
        world.ana.sign_in.unwrap(),
        "sign_out".into(),
        vec![],
        world.now(),
    );
    ended.await.unwrap();
    let started = world.life.start(&world.ana, request(), None, origin());
    assert_eq!(
        started.await.unwrap_err().code,
        ErrorCode::AuthSessionExpired
    );
    assert!(world.sessions().await.is_empty());
    let (outcome, subject, _) = decided(&world).await.remove(0);
    assert_eq!(outcome, Outcome::Success);
    assert!(subject.is_some());
}

/// AT-EXTN-04-6: a changed policy stops nothing that runs, and a resume is
/// decided by the one that stands then, however it is asked for.
#[tokio::test]
async fn a_resume_is_decided_again() {
    let mut world = World::with(&policy(&[("all", "permit", "")])).await;
    let session = world.running().await;
    adopt(
        &mut world,
        &policy(&[
            ("all", "permit", ""),
            ("no", "forbid", "session_type = \"terminal\""),
        ]),
    );
    world.restart(seconds(1)).await;
    world.pass().await;
    world.drive(session.id).await;
    let now = world.session(session.id).await;
    assert_eq!(now.state, SessionState::Running);
    assert_eq!(decided(&world).await.len(), 1);

    world.life.stop(&world.ana, now, origin()).await.unwrap();
    let stopped = world.drive(session.id).await;
    assert_eq!(stopped.state, SessionState::Stopped);
    let resumed = world
        .life
        .resume(&world.ana, stopped.clone(), origin())
        .await;
    assert_eq!(resumed.unwrap_err().code, ErrorCode::PolicyDenied);
    let opened = world
        .life
        .resume_for_open(session.id, RequestId::new())
        .await;
    assert_eq!(opened.unwrap_err().code, ErrorCode::PolicyDenied);
    assert_eq!(world.session(session.id).await, stopped);
    let all = decided(&world).await;
    assert_eq!(all.len(), 3);
    for (outcome, subject, detail) in &all[1..] {
        assert_eq!(*outcome, Outcome::Denied);
        assert_eq!(subject.as_deref(), Some(&*session.id.to_string()));
        assert_eq!(detail[2], json!(["no"]));
    }

    adopt(&mut world, &policy(&[("all", "permit", "")]));
    world.restart(seconds(1)).await;
    world.pass().await;
    let resumed = world.life.resume(&world.ana, stopped, origin()).await;
    assert_eq!(resumed.unwrap().generation, 2);
    assert_eq!(decided(&world).await.len(), 4);
}

/// AT-EXTN-02-1, AT-EXTN-02-2: a script is run once for a start. Its answer
/// goes with the session, over every later step and a restart, and the next
/// generation has its own.
#[tokio::test]
async fn a_script_is_run_once_for_each_start() {
    let mut own = PathBuf::new();
    let mut world = World::tuned("", |config| {
        own = config.agent.unix_socket.with_file_name("own");
        std::fs::create_dir(&own).unwrap();
        std::fs::set_permissions(&own, PermissionsExt::from_mode(0o755)).unwrap();
        let terminal = BUILT_IN
            .iter()
            .find(|(name, _)| *name == "terminal")
            .unwrap();
        let shell = terminal
            .1
            .replace("name = \"terminal\"", "name = \"shell\"");
        for (name, text) in [
            ("shell.toml", &*shell),
            ("shell.star", "def plan(ctx):\n    return {}\n"),
            (
                "answer.json",
                "{\"env\": {\"GENERATION\": \"first\"}, \"idle\": {\"max_lifetime\": \"2h\"}}",
            ),
        ] {
            std::fs::write(own.join(name), text).unwrap();
            std::fs::set_permissions(own.join(name), PermissionsExt::from_mode(0o644)).unwrap();
        }
        config.scripts_enabled = true;
        config.session_types.push("shell".into());
        for preset in &mut config.presets {
            preset.session_types.push("shell".into());
        }
    })
    .await;
    let runs = || std::fs::read(own.join("answer.runs")).unwrap().len();
    let mut asked = request();
    asked.session_type = Some("shell".into());
    let started = world.life.start(&world.ana, asked, None, origin()).await;
    let session = started.unwrap();
    std::fs::write(
        own.join("answer.json"),
        "{\"env\": {\"GENERATION\": \"second\"}}",
    )
    .unwrap();
    world.drive(session.id).await;
    let session = world.ready(session.id).await;
    assert_eq!(session.state, SessionState::Running);
    world.restart(seconds(1)).await;
    world.pass().await;
    let (_, plan) = world.life.connected(session.id, 1, NEW).await.unwrap();
    assert_eq!(plan.unwrap().env["GENERATION"], "first");
    assert_eq!(runs(), 1);
    // The limit of the script holds after the restart too.
    for _ in 0..(125 * 6) {
        world.clock.advance(seconds(10));
        world.life.judge_idleness().await.unwrap();
        if world.session(session.id).await.state != SessionState::Running {
            break;
        }
    }
    let later = world.session(session.id).await;
    assert_eq!(later.reason.code, Reason::StopRequestedByPolicy);
    let stopped = world.drive(session.id).await;
    assert_eq!(stopped.state, SessionState::Stopped, "{stopped:?}");
    world
        .life
        .resume(&world.ana, stopped, origin())
        .await
        .unwrap();
    let row = world.row(&session, 2).await;
    let kept = row.extension.scripted.unwrap();
    assert_eq!(kept["env"]["GENERATION"], "second");
    assert_eq!(runs(), 2);

    // A script that answers something else starts nothing, and that is told.
    std::fs::write(own.join("answer.json"), "{\"uid\": 0}").unwrap();
    let mut asked = request();
    asked.session_type = Some("shell".into());
    let error = world.life.start(&world.ana, asked, None, origin()).await;
    assert_eq!(
        error.unwrap_err().code,
        ErrorCode::SessionTypeDefinitionInvalid
    );
    let refused = world.events(AuditKind::DefinitionRefused).await;
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].detail["definition"], "shell");
}
