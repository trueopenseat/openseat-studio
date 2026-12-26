use super::super::tests::{Dir, NOW};
use super::*;
use crate::model::{ContentCookie, Shown};
use crate::repo::ContentCookies;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::id::{SignInSessionId, UserId};
use openseat_studio_types::secret::Secret;
use openseat_studio_types::sharing::Member;
use openseat_studio_types::{Handle, sharing};
use std::time::Duration;

const ANA: &str = "01900000-0000-7000-8000-000000000001";
const SIGN_IN: &str = "01900000-0000-7000-8000-000000000002";
const SESSION: &str = "01900000-0000-7000-8000-000000000003";
const HANDLE: &str = "abcdefgh234567ab";

async fn seeded(dir: &Dir) -> Engine {
    let store = dir.open().await.unwrap();
    let (now, end) = (NOW.millis(), later(7200).millis());
    let spec = serde_json::json!({
        "owner": ANA, "session_type": "code-server",
        "environment": {"kind": "preset", "name": "python"},
        "resource_profile": "small", "backend": "host",
        "identity_source": "host", "home": {"kind": "user"},
    });
    let sql = format!(
        "INSERT INTO users (id, name, external_groups, created_at, row_version)
         VALUES ('{ANA}', 'ana', '[\"dev\"]', {now}, 1);
         INSERT INTO sign_in_sessions (id, id_hash, user_id, method, created_at, auth_time,
             last_active_at, expires_at, groups, roles)
         VALUES ('{SIGN_IN}', 'h', '{ANA}', 'local', {now}, {now}, {now}, {end}, '[]', '[]');
         INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason,
             generation, intent, intent_attempts, created_at, state_changed_at, row_version)
         VALUES ('{SESSION}', '{ANA}', '{spec}', 'host', '{HANDLE}', 'running',
             '{{\"code\":\"ready\",\"detail\":\"\"}}', 1, 'none', 0, {now}, {now}, 1);"
    );
    store.seed(Box::leak(sql.into_boxed_str())).await.unwrap();
    store
}

fn later(seconds: u64) -> Timestamp {
    NOW.plus(Duration::from_secs(seconds))
}

fn proof() -> Proof {
    Proof {
        user: UserId::parse(ANA).unwrap(),
        shown: Shown::SignIn(SignInSessionId::parse(SIGN_IN).unwrap()),
        administrator: false,
    }
}

fn grant(port: u16, audience: Audience) -> PortGrant {
    let link = audience == Audience::PublicLink;
    PortGrant {
        id: PortGrantId::new(),
        session_id: SessionId::parse(SESSION).unwrap(),
        generation: 1,
        port,
        audience,
        principals: Vec::new(),
        expires_at: link.then(|| later(60)),
        state: GrantState::Live,
        created_at: NOW,
        credential: link.then(|| sharing::link_credential().unwrap().hash()),
    }
}

fn shared() -> Events {
    let actor = Actor::user(UserId::parse(ANA).unwrap());
    vec![NewAuditEvent::new(
        AuditKind::PortShared,
        actor,
        Outcome::Success,
    )]
}

async fn share(store: &Engine, grant: &PortGrant, most: u32) -> Result<()> {
    store
        .share_port(grant.clone(), most, proof(), shared(), NOW)
        .await
}

fn cookie_of(grant: &PortGrant) -> (LinkCookie, SecretHash) {
    let hash = Secret::random().unwrap().hash();
    let cookie = LinkCookie {
        id_hash: hash,
        grant: grant.id,
        session_id: grant.session_id,
        generation: grant.generation,
        port_host: format!("{HANDLE}-p{}", grant.port),
        created_at: NOW,
        expires_at: grant.expires_at.unwrap(),
    };
    (cookie, hash)
}

async fn access(store: &Engine, port: u16, link: Option<LinkProof>) -> PortAccess {
    let query = PortQuery {
        handle: Handle::parse(HANDLE).unwrap(),
        port,
        cookie: None,
        link,
    };
    store.port_access(query).await.unwrap()
}

async fn events(store: &Engine) -> i64 {
    let sql = "SELECT COUNT(*) FROM audit_events";
    let count = sqlx::query_scalar(sql).fetch_one(&store.readers()).await;
    count.unwrap()
}

/// AT-PORT-07-5, AT-PORT-05-8: a new share takes the place of the old one,
/// with its credential and its visitors.
#[tokio::test]
async fn a_second_share_replaces_the_first() {
    let Some(dir) = Dir::ready() else { return };
    let store = seeded(&dir).await;
    let mut first = grant(8080, Audience::PublicLink);
    first.principals = vec![Member::Group("dev".into())];
    share(&store, &first, 1).await.unwrap();
    let id = first.session_id;
    assert_eq!(store.port_grants(id, 1).await.unwrap(), [first.clone()]);
    let (cookie, hash) = cookie_of(&first);
    let kept = store.create_link_cookie(cookie, 9, vec![], NOW).await;
    assert!(kept.unwrap());
    let by_cookie = Some(LinkProof::Cookie(hash));
    let found = access(&store, 8080, by_cookie).await;
    assert_eq!(found.link, Some(first.clone()));
    assert_eq!(found.link_cookie.unwrap().expires_at, later(60));
    assert_eq!(found.owner.unwrap().external_groups, ["dev"]);

    // At the cap of one the same audience is still shared again.
    let second = grant(8080, Audience::PublicLink);
    share(&store, &second, 1).await.unwrap();
    assert_eq!(store.port_grants(id, 1).await.unwrap()[0].id, second.id);
    let found = access(&store, 8080, by_cookie).await;
    assert!(found.link.is_none() && found.link_cookie.is_none());
    let old = Some(LinkProof::Credential(first.credential.unwrap()));
    assert!(access(&store, 8080, old).await.link.is_none());
    let new = Some(LinkProof::Credential(second.credential.unwrap()));
    // It is found from another port too, and the proxy compares the port.
    assert_eq!(access(&store, 9090, new).await.link, Some(second));
    assert_eq!(events(&store).await, 2);
}

/// AT-PORT-08-5.
#[tokio::test]
async fn the_cap_counts_the_grants_that_live() {
    let Some(dir) = Dir::ready() else { return };
    let store = seeded(&dir).await;
    let mut named = grant(8080, Audience::Named);
    named.expires_at = Some(later(5));
    share(&store, &named, 2).await.unwrap();
    share(&store, &grant(8081, Audience::Named), 2)
        .await
        .unwrap();
    let third = grant(8082, Audience::SignedIn);
    let error = share(&store, &third, 2).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::SharingGrantLimitReached);
    assert_eq!(events(&store).await, 2);
    share(&store, &grant(8081, Audience::Named), 2)
        .await
        .unwrap();
    // One that has expired counts no more.
    store
        .share_port(third, 2, proof(), vec![], later(5))
        .await
        .unwrap();
}

/// Whoever has a link cannot fill the disk with cookies and events.
#[tokio::test]
async fn a_link_has_so_many_visitors_and_no_more() {
    let Some(dir) = Dir::ready() else { return };
    let store = seeded(&dir).await;
    let (one, two) = (
        grant(8080, Audience::PublicLink),
        grant(9090, Audience::PublicLink),
    );
    let visit = |link: &PortGrant| store.create_link_cookie(cookie_of(link).0, 2, shared(), NOW);
    for link in [&one, &two] {
        share(&store, link, 9).await.unwrap();
    }
    assert!(visit(&one).await.unwrap() && visit(&one).await.unwrap());
    let before = events(&store).await;
    let refused = visit(&one).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::SharingLinkRateLimited);
    assert_eq!(events(&store).await, before);
    assert!(visit(&two).await.unwrap(), "another link");
    // Shared again it begins anew.
    let again = grant(8080, Audience::PublicLink);
    share(&store, &again, 9).await.unwrap();
    assert!(visit(&again).await.unwrap());
}

/// AT-PORT-07-1, AT-PORT-07-3.
#[tokio::test]
async fn a_grant_is_taken_back_once() {
    let Some(dir) = Dir::ready() else { return };
    let store = seeded(&dir).await;
    let (named, link) = (
        grant(8080, Audience::Named),
        grant(8080, Audience::PublicLink),
    );
    for grant in [&named, &link] {
        share(&store, grant, 9).await.unwrap();
    }
    let (cookie, hash) = cookie_of(&link);
    store
        .create_link_cookie(cookie, 9, vec![], NOW)
        .await
        .unwrap();
    let revoke = |id, at| store.revoke_grant(id, proof(), shared(), at);
    assert!(revoke(link.id, NOW).await.unwrap());
    assert!(!revoke(link.id, NOW).await.unwrap());
    assert!(!revoke(PortGrantId::new(), NOW).await.unwrap());
    assert_eq!(events(&store).await, 3, "a refusal writes none here");
    let found = access(&store, 8080, Some(LinkProof::Cookie(hash))).await;
    assert!(found.link_cookie.is_none());
    // The row stays, so that the port is known as one that was shared.
    assert_eq!(found.grants.len(), 2);
    let (late, _) = cookie_of(&link);
    let kept = store.create_link_cookie(late, 9, vec![], NOW).await;
    assert!(!kept.unwrap());
    // Somebody else's grant is not there for them.
    let mut other = proof();
    other.user = UserId::new();
    let refused = store.revoke_grant(named.id, other, vec![], NOW).await;
    assert_eq!(refused.unwrap_err().code, ErrorCode::AuthSessionExpired);
    assert!(revoke(named.id, NOW).await.unwrap());
}

/// AT-PORT-07-3, AT-PORT-06-5: an expired grant is not taken back, and an
/// expired link gives no cookie.
#[tokio::test]
async fn what_has_expired_is_over() {
    let Some(dir) = Dir::ready() else { return };
    let store = seeded(&dir).await;
    let link = grant(8080, Audience::PublicLink);
    share(&store, &link, 9).await.unwrap();
    let end = later(60);
    let (cookie, _) = cookie_of(&link);
    let kept = store.create_link_cookie(cookie, 9, vec![], end).await;
    assert!(!kept.unwrap());
    let gone = store.revoke_grant(link.id, proof(), vec![], end).await;
    assert!(!gone.unwrap());
    assert!(link.is_expired(end) && !link.is_expired(later(59)));
}

/// AT-PORT-07-4: a grant of a session that does not run in its generation is
/// none, and a new one is not made behind a stop.
#[tokio::test]
async fn a_grant_ends_with_its_generation() {
    let Some(dir) = Dir::ready() else { return };
    let store = seeded(&dir).await;
    let named = grant(8080, Audience::Named);
    share(&store, &named, 9).await.unwrap();
    assert_eq!(store.standing_grants().await.unwrap().len(), 1);
    assert_eq!(
        store.standing_grants().await.unwrap()[0].owner_groups,
        ["dev"]
    );
    let mut tx = store.begin().await.unwrap();
    end_grants(&mut tx, named.session_id, NOW).await.unwrap();
    tx.commit().await.unwrap();
    assert!(
        store
            .port_grants(named.session_id, 1)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.port_grant(named.id).await.unwrap().unwrap().state,
        GrantState::Ended
    );
    store
        .seed("UPDATE sessions SET generation = 2")
        .await
        .unwrap();
    assert!(access(&store, 8080, None).await.grants.is_empty());
    let error = share(&store, &grant(8080, Audience::Named), 9).await;
    assert_eq!(error.unwrap_err().code, ErrorCode::SharingNotShareable);
}

/// AT-PORT-01-1: the cookie of one host is none of another.
#[tokio::test]
async fn a_cookie_is_bound_to_its_port() {
    let Some(dir) = Dir::ready() else { return };
    let store = seeded(&dir).await;
    let hash = Secret::random().unwrap().hash();
    let cookie = ContentCookie {
        id_hash: hash,
        user_id: UserId::parse(ANA).unwrap(),
        session_id: SessionId::parse(SESSION).unwrap(),
        generation: 1,
        port: Some(8080),
        sign_in_session_id: SignInSessionId::parse(SIGN_IN).unwrap(),
        created_at: NOW,
        expires_at: later(60),
        revoked_at: None,
        revoked_cause: None,
    };
    store
        .create_content_cookie(cookie, vec![], NOW)
        .await
        .unwrap();
    for (port, found) in [(8080, true), (8081, false)] {
        let query = PortQuery {
            handle: Handle::parse(HANDLE).unwrap(),
            port,
            cookie: Some(hash),
            link: None,
        };
        let access = store.port_access(query).await.unwrap();
        assert_eq!(access.content.cookie.is_some(), found, "{port}");
        assert_eq!(access.content.user.is_some(), found, "{port}");
    }
    let query = crate::model::ContentQuery {
        handle: Handle::parse(HANDLE).unwrap(),
        cookie: Some(hash),
    };
    assert!(store.content_access(query).await.unwrap().cookie.is_none());
}

/// AT-PORT-03-3.
#[tokio::test]
async fn a_group_is_known_by_its_members() {
    let Some(dir) = Dir::ready() else { return };
    let store = seeded(&dir).await;
    let asked = vec!["dev".into(), "ghost-team".into(), "de".into()];
    let unknown = store.unknown_groups(asked).await.unwrap();
    assert_eq!(unknown, ["ghost-team", "de"]);
}
