//! The listeners that an agent reports.

use super::*;
use openseat_studio_types::agent::{ListenerRole, PortListener, PortsReport};

fn on(port: u16) -> PortListener {
    let address = "127.0.0.1".parse().unwrap();
    PortListener::Tcp {
        address,
        port,
        role: ListenerRole::Program,
    }
}

fn report(listeners: Vec<PortListener>) -> AgentFrame {
    AgentFrame::Ports(PortsReport { seq: 9, listeners })
}

/// AT-PORT-01-4, the freshness of the list.
#[tokio::test]
async fn a_list_says_when_it_is_not_current() {
    let world = World::new().await;
    let session = world.running().await;
    assert_eq!(world.life.listening(&session), None);
    let first = world.now();
    world.say(&session, report(vec![on(8080)])).await;
    let listening = |stale, at, port| {
        Some(Listening {
            at,
            stale,
            listeners: vec![on(port)],
        })
    };
    // The interval has five seconds by default.
    world.clock.advance(seconds(6));
    assert_eq!(
        world.life.listening(&session),
        listening(false, first, 8080)
    );
    world.clock.advance(seconds(2));
    assert_eq!(world.life.listening(&session), listening(true, first, 8080));

    let second = world.now();
    world.say(&session, report(vec![on(9090)])).await;
    assert_eq!(
        world.life.listening(&session),
        listening(false, second, 9090)
    );
    let gone = world.life.disconnected(session.id, session.generation);
    gone.await.unwrap();
    assert_eq!(
        world.life.listening(&session),
        listening(true, second, 9090)
    );
}

#[tokio::test]
async fn a_list_belongs_to_its_generation() {
    let world = World::new().await;
    let session = world.running().await;
    let next = Session {
        generation: 2,
        ..session.clone()
    };
    world.say(&next, report(vec![on(9090)])).await;
    world.say(&session, report(vec![on(8080)])).await;
    assert_eq!(world.life.listening(&session), None);
    assert_eq!(world.life.listening(&next).unwrap().listeners, [on(9090)]);
    world.life.forget(session.id);
    assert_eq!(world.life.listening(&next), None);
}
