//! The lifecycle of sessions on a `kubernetes` backend. The cluster is the
//! host in memory; what is another thing there is what the lifecycle does.

use super::*;
use openseat_studio_types::identity::IdentitySource;
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::kubernetes::pod;

const IMAGE: &str = "registry.example.org/team@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

pub(super) async fn cluster(mode: IdentityMode) -> World {
    let world = World::tuned("", |config| {
        config.backends[0].kind = BackendKind::Kubernetes;
        config.backends[0].identity_mode = mode;
        config.presets[0].base = IMAGE.into();
    })
    .await;
    let (name, digest) = IMAGE.split_once('@').unwrap();
    let list =
        format!("[[artefacts]]\nkind = \"image\"\nartefact = \"{name}\"\ndigest = \"{digest}\"\n");
    let socket = &world.life.parts.config.agent.unix_socket;
    std::fs::write(socket.with_file_name("artefacts.toml"), list).unwrap();
    world
}

async fn refused(world: &World, who: &Admitted) -> Error {
    let started = world.life.start(who, request(), None, origin()).await;
    started.unwrap_err()
}

/// AT-IDEN-06-5: a start and a resume. What failed still has the home.
#[tokio::test]
async fn a_person_has_one_session_there_at_a_time() {
    let world = cluster(IdentityMode::Allocated).await;
    let first = world.running().await;
    assert_eq!(first.spec.identity_source, IdentitySource::Allocated);
    let error = refused(&world, &world.ana).await;
    assert_eq!(error.code, ErrorCode::SessionLimitReached);
    assert_eq!(error.detail["backend"], "local");
    // Step 3 comes before the preset is looked at.
    let mut unknown = request();
    unknown.environment = Environment::Preset {
        name: "nothing".into(),
    };
    let early = world.life.start(&world.ana, unknown, None, origin()).await;
    assert_eq!(early.unwrap_err().code, ErrorCode::SessionLimitReached);
    let events = world.events(AuditKind::SessionLaunched).await;
    assert_eq!(events.last().unwrap().outcome, Outcome::Denied);

    let stop = world.life.stop(&world.ana, first.clone(), origin()).await;
    let first = world.drive(stop.unwrap().id).await;
    let second = world.running().await;
    world.host.exit(&second.handle.object_name(1), 1);
    world.pass().await;
    let second = world.session(second.id).await;
    assert_eq!(second.state, SessionState::Failed);
    let resumed = world.life.resume(&world.ana, first, origin()).await;
    assert_eq!(resumed.unwrap_err().code, ErrorCode::SessionLimitReached);
    // The failed one itself goes on.
    let resumed = world.life.resume(&world.ana, second, origin()).await;
    assert_eq!(resumed.unwrap().generation, 2);
    // Another person is not concerned.
    let other = world.life.start(&world.adm, request(), None, origin());
    other.await.unwrap();
}

/// AT-IDEN-06-5, the race.
#[tokio::test]
async fn two_starts_at_one_moment_make_one_session() {
    let world = cluster(IdentityMode::Allocated).await;
    let start = || world.life.start(&world.ana, request(), None, origin());
    let (a, b) = tokio::join!(start(), start());
    assert_eq!(u8::from(a.is_ok()) + u8::from(b.is_ok()), 1);
    let error = a.err().or(b.err()).unwrap();
    assert_eq!(error.code, ErrorCode::SessionLimitReached);
    assert_eq!(world.sessions().await.len(), 1);
}

/// In directory mode everybody's homes are on a file server.
#[tokio::test]
async fn directory_mode_has_no_such_limit() {
    let world = cluster(IdentityMode::Directory).await;
    let first = world.running().await;
    assert_eq!(first.spec.identity_source, IdentitySource::Directory);
    world.running().await;
}

/// LIFE-04 rule 4, AT-LNCH-05-6: the pod of a start that failed before its
/// agent came goes, and its log and its cause stay.
#[tokio::test]
async fn a_pod_without_an_agent_goes_when_its_start_fails() {
    let world = cluster(IdentityMode::Allocated).await;
    let session = world.start().await;
    world.drive(session.id).await;
    let name = session.handle.object_name(1);
    world.host.log_lines(&name, &["pulling"]);
    *lock(&world.script.last_word) =
        Some("launcher.start_failed: The image could not be pulled.\n".into());
    world.host.exit(&name, 1);
    let failed = world.drive(session.id).await;
    assert_eq!(failed.state, SessionState::Failed);
    assert_eq!(failed.reason.code, Reason::ObjectExited);
    let detail = &failed.reason.detail;
    assert!(
        detail.starts_with("launcher.start_failed: The image could not be pulled. "),
        "{detail}"
    );
    assert!(world.objects().await.is_empty());
    assert_eq!(
        world.row(&session, 1).await.status,
        ObjectRowStatus::Removed
    );
    assert_eq!(world.count("delete"), 1);
    assert_eq!(world.count("stop"), 0);
    let log = world.store.startup_log(session.id, 1).await.unwrap();
    let log = log.unwrap().tail.to_string();
    assert!(log.contains("pulling") && log.contains("could not be pulled"));
}

/// KUBE-05: the code that says why a start failed is the first word of the
/// reason, also where the cluster itself has nothing to say.
#[tokio::test]
async fn a_failed_start_says_its_code_first() {
    let world = cluster(IdentityMode::Allocated).await;
    let silent = world.start().await;
    let failed = world.work(silent.id, seconds(230)).await;
    assert_eq!(failed.reason.code, Reason::AgentNeverConnected);
    let detail = &failed.reason.detail;
    assert!(detail.starts_with("agent.not_connected: "), "{detail}");

    let world = cluster(IdentityMode::Allocated).await;
    let ended = world.start().await;
    world.drive(ended.id).await;
    world.host.exit(&ended.handle.object_name(1), 3);
    let failed = world.drive(ended.id).await;
    let detail = &failed.reason.detail;
    assert!(detail.starts_with("launcher.start_failed: "), "{detail}");
    assert!(detail.contains("exit code was 3"), "{detail}");

    // Step 7: a claim of somebody else. No pod was made, and none goes.
    let world = cluster(IdentityMode::Allocated).await;
    let refused = world.start().await;
    let foreign = Error::new(ErrorCode::IdentityHomeNotOwned, "a path of a host");
    let foreign = foreign
        .with("claim", "openseat-studio-home-1")
        .with("volume", "pvc-1");
    *lock(&world.script.refuses) = Some(("prepare_home", foreign));
    let failed = world.work(refused.id, seconds(310)).await;
    assert_eq!(failed.reason.code, Reason::StartTimeout);
    let detail = &failed.reason.detail;
    assert!(detail.starts_with("identity.home_not_owned: "), "{detail}");
    // AT-STOR-02-3: the person and the operator read which claim it is.
    assert!(detail.contains("openseat-studio-home-1"), "{detail}");
    assert!(detail.contains("on the volume pvc-1"), "{detail}");
    assert!(!detail.contains("a path of a host"), "{detail}");
    assert_eq!((world.count("start"), world.count("delete")), (0, 0));
}

/// The same rule: a cluster that does not answer is not asked again, and an
/// agent that was there makes it a start like every other.
#[tokio::test]
async fn a_pod_stays_where_it_cannot_go_or_had_its_agent() {
    let world = cluster(IdentityMode::Allocated).await;
    let session = world.start().await;
    world.drive(session.id).await;
    world
        .host
        .fail("delete", ErrorCode::LauncherUnavailable, None);
    world.host.exit(&session.handle.object_name(1), 1);
    let failed = world.drive(session.id).await;
    assert_eq!(failed.state, SessionState::Failed);
    assert_eq!(world.count("delete"), 1);
    assert_eq!(world.objects().await.len(), 1);
    assert_eq!(
        world.row(&session, 1).await.status,
        ObjectRowStatus::Present
    );

    let world = cluster(IdentityMode::Allocated).await;
    let session = world.start().await;
    let session = world.drive(session.id).await;
    world.connect(&session).await;
    world.host.exit(&session.handle.object_name(1), 1);
    let failed = world.drive(session.id).await;
    assert_eq!(failed.state, SessionState::Failed);
    assert_eq!(world.count("delete"), 0);
}

/// LIFE-03: a mapping that names another person keeps people apart, as a
/// protection does.
#[tokio::test]
async fn a_mapping_that_does_not_fit_is_a_missing_protection() {
    let world = cluster(IdentityMode::Directory).await;
    let session = world.start().await;
    let conflict = Error::of(ErrorCode::IdentityMappingConflict);
    *lock(&world.script.refuses) = Some(("validate", conflict));
    let failed = world.drive(session.id).await;
    assert_eq!(failed.reason.code, Reason::LaunchRefusedProtection);
    assert!(failed.reason.detail.contains("identity.mapping_conflict"));
}

/// KUBE-02, AT-LNCH-05-1: state that cannot lie on a file server has its
/// place in the template of each mode.
#[tokio::test]
async fn the_plan_knows_the_places_in_a_pod() {
    for (mode, place) in [
        (IdentityMode::Allocated, "/home/openseat-studio/state"),
        (IdentityMode::Directory, "/run/openseat-studio-state"),
    ] {
        let world = cluster(mode).await;
        world.start().await;
        let records = world.host.records();
        let judged = records.iter().find(|r| r.operation == "validate").unwrap();
        let plan = &judged.arguments["plan"]["env"]["OPENSEAT_STUDIO_LOCAL_STATE"];
        assert_eq!(plan, place, "{}", judged.arguments);
        let command = judged.arguments["plan"]["command"].as_array().unwrap();
        assert!(command.contains(&pod::ACCOUNT_SHELL.into()), "{command:?}");
    }
}
