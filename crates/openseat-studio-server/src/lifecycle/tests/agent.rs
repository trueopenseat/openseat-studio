//! The lifecycle behind the real endpoint of the agents: a client that speaks
//! the side of the agent, over the socket.

use super::*;
use crate::agents::tests::{Agent, dial, redial, uid, until};
use openseat_studio_store::model::UserChange;
use openseat_studio_types::agent::ServerFrame;
use openseat_studio_types::secret::Secret;
use openseat_studio_types::units;

struct Served {
    world: World,
    session: Session,
    agent: Agent,
    credential: Secret,
}

impl Served {
    /// A session that its agent started, over the socket, with the token that
    /// the backend was given.
    async fn new(heartbeat: &str) -> Self {
        let interval = units::Duration::parse(heartbeat).unwrap();
        let world = World::tuned("", |config| config.agent.heartbeat_interval = interval).await;
        // The endpoint looks at the account of its peer, which is this test.
        lock(&world.accounts).insert(world.ana.caller.user, account("ana", uid()));
        let (agents, events) = (world.life.parts.agents.clone(), world.life.clone());
        // It ends with the runtime of the test.
        tokio::spawn(async move { agents.serve(events).await });
        until(async || world.socket().exists()).await;

        let id = world.start().await.id;
        let session = world.drive(id).await;
        let token = world.host.placed_token(&session.handle.object_name(1));
        let token = Secret::new(token.unwrap());
        let mut agent = dial(&world.socket(), &token).await.unwrap();
        agent.hello(&session, false).await;
        let credential = agent.welcome().await.credential.unwrap().secret;
        assert!(matches!(agent.next().await, ServerFrame::Plan(_)));
        agent.beat(1).await;
        let starting = world.session(id).await;
        assert_eq!(starting.reason.code, Reason::StartingProduct);
        agent.ready(2, "").await;
        agent.beat(3).await;
        let session = world.session(id).await;
        assert_eq!(session.state, SessionState::Running);
        Self {
            world,
            session,
            agent,
            credential,
        }
    }

    async fn now(&self) -> Session {
        self.world.session(self.session.id).await
    }

    async fn gone(&self) {
        until(async || !self.world.life.signals(&self.session).agent_connected).await;
    }
}

fn ended(seq: u64, code: i32) -> AgentFrame {
    AgentFrame::Exit(ExitReport {
        seq,
        code: Some(code),
        signal: None,
        reason: None,
    })
}

impl World {
    fn socket(&self) -> PathBuf {
        self.dir.join("agent.sock")
    }
}

/// AT-SESS-11-6: silence, the grace (T11) and the return (T12).
#[tokio::test]
async fn a_silent_agent_fails_the_session_and_its_return_brings_it_back() {
    let mut served = Served::new("100ms").await;
    let told = Arc::new(Mutex::new(Vec::new()));
    let heard = told.clone();
    let hear = move |id| lock(&heard).push(id);
    served.world.life.on_left_running(hear);
    assert_eq!(served.agent.closed().await, "normal");
    served.gone().await;
    let world = &served.world;
    world.clock.advance(seconds(119));
    world.life.check_contacts().await.unwrap();
    assert_eq!(served.now().await.state, SessionState::Running);
    world.clock.advance(seconds(1));
    world.life.check_contacts().await.unwrap();
    let failed = served.now().await;
    assert_eq!(failed.state, SessionState::Failed);
    assert_eq!(failed.reason.code, Reason::AgentUnreachable);
    // The proxy learns at once of an end that no request asked for.
    assert_eq!(*lock(&told), [failed.id]);
    assert_eq!(world.objects().await.len(), 1);
    assert_eq!(world.count("stop") + world.count("delete"), 0);

    let mut agent = redial(&world.socket(), &served.credential).await;
    agent.hello(&failed, false).await;
    assert!(agent.welcome().await.credential.is_none());
    assert!(matches!(agent.next().await, ServerFrame::Plan(_)));
    let back = served.now().await;
    assert_eq!(back.state, SessionState::Running);
    assert_eq!(back.reason.code, Reason::AgentReconnected);
    assert_eq!(lock(&told).len(), 1);
    assert!(world.life.signals(&back).agent_connected);
}

/// AT-SESS-11-8: nothing brings back a product that ended but a resume.
#[tokio::test]
async fn the_agent_of_a_failed_session_gets_no_plan_and_changes_nothing() {
    let mut served = Served::new("30s").await;
    served.agent.send(&ended(4, 3)).await;
    served.agent.beat(5).await;
    let failed = served.now().await;
    assert_eq!(failed.reason.code, Reason::ProductExited);

    let Served {
        world,
        agent,
        credential,
        ..
    } = served;
    drop(agent);
    let mut agent = redial(&world.socket(), &credential).await;
    agent.hello(&failed, false).await;
    agent.welcome().await;
    // The next frame is the answer to the heartbeat, so no plan came.
    agent.beat(6).await;
    agent.ready(7, "").await;
    agent.beat(8).await;
    assert_eq!(world.session(failed.id).await, failed);
    assert!(world.life.signals(&failed).agent_connected);
    // The resume ends this agent, and its secret with it.
    world.clock.advance(seconds(1));
    let resumed = world.life.resume(&world.ana, failed, origin()).await;
    assert_eq!(resumed.unwrap().generation, 2);
    assert_eq!(dial(&world.socket(), &credential).await.err(), Some(401));
}

/// Every end of a generation ends the secret in use and the one that it
/// replaced, which is otherwise good for a minute more.
#[tokio::test]
async fn the_end_of_a_generation_ends_both_secrets_of_a_rotation() {
    for way in ["stop", "delete", "resume", "disable", "force"] {
        let mut served = Served::new("30s").await;
        let world = &served.world;
        world.clock.advance(seconds(6 * 3600));
        served.agent.beat(4).await;
        let ServerFrame::RotateCredential(rotation) = served.agent.next().await else {
            panic!("no rotation");
        };
        served.agent.send(&AgentFrame::CredentialAck {}).await;
        served.agent.beat(5).await;
        let both = [&served.credential, &rotation.credential.secret];
        // Both are good now, and only the live connection is in the way.
        for secret in both {
            assert_eq!(
                dial(&world.socket(), secret).await.err(),
                Some(409),
                "{way}"
            );
        }

        let (ana, life, id) = (&world.ana, &world.life, served.session.id);
        let session = served.now().await;
        match way {
            "stop" => drop(life.stop(ana, session, origin()).await.unwrap()),
            "delete" => life.delete(ana, session, origin()).await.unwrap(),
            "resume" => {
                served.agent.send(&ended(6, 1)).await;
                served.agent.beat(7).await;
                let failed = world.session(id).await;
                life.resume(ana, failed, origin()).await.unwrap();
            }
            "disable" => {
                let user = ana.caller.user;
                let disable = UserChange::Disable { mapped: false };
                let now = world.now();
                let store = &world.store;
                store
                    .change_user(user, None, disable, None, vec![], now)
                    .await
                    .unwrap();
            }
            _ => {
                world.host.fail("stop", ErrorCode::LauncherStopFailed, None);
                life.delete(ana, session, origin()).await.unwrap();
                let failing = world.drive(id).await;
                life.force_delete(&world.adm, failing, origin())
                    .await
                    .unwrap();
            }
        }
        // At once, before the worker did anything.
        for secret in both {
            assert_eq!(
                dial(&world.socket(), secret).await.err(),
                Some(401),
                "{way}"
            );
        }
        if way != "resume" {
            world.drive(id).await;
        }
        for secret in both {
            let rows = world.store.agent_credentials(secret.hash().lookup()).await;
            for row in rows.unwrap() {
                let ended = row.revoked_at.is_some_and(|at| at <= world.now());
                assert!(ended, "{way}: {row:?} at {}", world.now());
            }
        }
    }
}
