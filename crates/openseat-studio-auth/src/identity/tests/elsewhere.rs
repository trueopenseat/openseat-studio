//! Identities for sessions on other hosts.

use super::*;
use openseat_studio_store::model::User;
use openseat_studio_store::repo::Users;

const AGENT: &str = "[agent]\nurl = \"https://studio.example.com:8490/api/v1/agent/connect\"\n\
     trust_anchor = \"/etc/openseat-studio/ca.pem\"\n";
const AGENT_IMAGE: &str = "agent_image = \"registry.example.com/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n";

/// A Studio with two allocated backends, of two kinds, and one of the
/// directory.
async fn cluster(more: &str) -> World {
    let text = format!(
        "{more}{AGENT}[auth.local]\nposix_name_from = \"login_name\"\n\
         [[backends]]\nname = \"k8s\"\nkind = \"kubernetes\"\ndefault = true\n\
         session_namespace = \"sessions\"\nstorage_class = \"fast\"\n{AGENT_IMAGE}\
         [[backends]]\nname = \"batch\"\nkind = \"external\"\n\
         executable = \"/opt/batch\"\nidentity_mode = \"allocated\"\n\
         [[backends]]\nname = \"campus\"\nkind = \"kubernetes\"\n\
         identity_mode = \"directory\"\nsession_namespace = \"campus\"\n\
         shared_home_claim = \"homes\"\nshared_home_servers = [\"10.20.0.5\"]\n{AGENT_IMAGE}"
    );
    world(&text).await
}

/// A user with one login identity.
async fn user(world: &World, name: &str, method: SignInMethod, key: &str) -> UserId {
    let user = User {
        id: UserId::new(),
        name: name.into(),
        display_name: Some("Dana Example".into()),
        disabled_at: None,
        external_groups: Vec::new(),
        groups_at: None,
        allocated_uid: None,
        created_at: NOW,
        row_version: 1,
        administrator: false,
    };
    let login = LoginIdentity {
        id: LoginIdentityId::new(),
        user_id: user.id,
        method,
        account_key: key.into(),
        posix_name_proposals: vec![],
        password_hash: None,
        one_time_expires_at: None,
    };
    let id = user.id;
    world
        .store
        .create_user(user, login, None, vec![], NOW)
        .await
        .unwrap();
    id
}

async fn on(world: &World, user: UserId, backend: &str) -> Result<PosixIdentity> {
    let accounts = &world.accounts;
    accounts.resolve(user, backend, RequestId::new()).await
}

/// AT-IDEN-06-1 and AT-IDEN-06-2, as far as the server has a part in them.
#[tokio::test]
async fn the_studio_gives_a_uid_and_asks_nobody() {
    let world = cluster("").await;
    let ana = user(&world, "ana", SignInMethod::Local, "ana").await;
    let given = on(&world, ana, "k8s").await.unwrap();
    let wanted = PosixIdentity {
        uid: 2_100_000_000,
        gid: 2_100_000_000,
        groups: vec![],
        name: "ana".into(),
        home: "/home/openseat-studio/home".into(),
        shell: "/bin/sh".into(),
    };
    assert_eq!(given, wanted);
    assert_eq!(on(&world, ana, "k8s").await.unwrap(), wanted);
    // The counter is one for both kinds of backend.
    let ben = user(&world, "ben", SignInMethod::Local, "ben").await;
    let second = on(&world, ben, "batch").await.unwrap();
    assert_eq!(second.uid, 2_100_000_001);
    assert!(world.directory.1.lock().unwrap().is_empty());
    let events = world.events().await;
    let pinned: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "identity.pinned")
        .collect();
    assert_eq!(pinned.len(), 2);
    let detail = &pinned[0].detail;
    assert_eq!(detail["source"], "allocated");
    assert_eq!(detail["backend"], "k8s");
    assert_eq!(detail["uid"], 2_100_000_000_u32);
}

/// AT-IDEN-08-2: no name that the Studio made, no address and no name of an
/// account of the image comes into the pod.
#[tokio::test]
async fn a_person_without_a_name_gets_the_one_of_the_uid() {
    let world = cluster("").await;
    let key = "https://login.example.org|1234";
    let made = crate::external::derived_name(SignInMethod::Oidc, key);
    let people = [
        (made.as_str(), SignInMethod::Oidc, key),
        (
            "dana@example.org",
            SignInMethod::Pam,
            "1001|dana@example.org",
        ),
        ("root", SignInMethod::Local, "root"),
    ];
    for (uid, (name, method, key)) in (2_100_000_000..).zip(people) {
        let id = user(&world, name, method, key).await;
        let given = on(&world, id, "k8s").await.unwrap();
        assert_eq!((given.uid, given.name), (uid, format!("u{uid}")));
    }
}

/// AT-IDEN-06-3: the code, its answer and nothing written.
#[tokio::test]
async fn a_full_range_refuses_the_next_person() {
    let world =
        cluster("[identity]\nallocated_uid_min = 2100000000\nallocated_uid_max = 2100000001\n")
            .await;
    for name in ["ana", "ben"] {
        let id = user(&world, name, SignInMethod::Local, name).await;
        on(&world, id, "k8s").await.unwrap();
    }
    let kai = user(&world, "kai", SignInMethod::Local, "kai").await;
    let error = on(&world, kai, "k8s").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::IdentityAllocationExhausted);
    // What the operator does about it, also for the person who was refused.
    assert!(
        error.message.contains("identity.allocated_uid_max"),
        "{}",
        error.message
    );
    assert!(world.store.pins(kai).await.unwrap().is_empty());
}

/// KUBE-02 and SIGN-14: the account of the directory with the home of the
/// pod. AT-IDEN-08-3: uids that nobody has are refused.
#[tokio::test]
async fn an_account_of_the_directory_has_its_home_in_the_pod() {
    let world = cluster("").await;
    let ana = user(&world, "ana", SignInMethod::Local, "ana").await;
    for uid in [65_534, 2_100_000_000, 2_147_483_648] {
        world.change(|a| a.uid = uid);
        let error = on(&world, ana, "campus").await.unwrap_err();
        assert_eq!(error.code, ErrorCode::IdentityUidRefused, "{uid}");
    }
    assert!(world.store.pins(ana).await.unwrap().is_empty());
    world.change(|a| a.uid = 1001);
    let found = on(&world, ana, "campus").await.unwrap();
    assert_eq!(found.home, PathBuf::from("/home/openseat-studio/ana"));
    assert_eq!(found.shell, PathBuf::from("/bin/sh"));
    assert_eq!((found.uid, &found.groups[..]), (1001, &[27, 100][..]));
    let pins = world.store.pins(ana).await.unwrap();
    assert_eq!(pins[0].source, IdentitySource::Directory);
}

/// The owner mapping with one person in it.
struct Mapping(UserId);

impl MappedGroups for Mapping {
    fn groups(&self, backend: String, owner: UserId) -> BoxFuture<'_, Result<Vec<u32>>> {
        let known = backend == "campus" && owner == self.0;
        Box::pin(async move {
            known
                .then(|| vec![71000])
                .ok_or_else(|| Error::of(ErrorCode::IdentityMappingConflict))
        })
    }
}

/// A Studio whose provider says the uid and the gid.
async fn numbered() -> World {
    let oidc = "[auth]\nmethods = [\"local\", \"oidc\"]\n[auth.oidc]\nissuer = \"https://login.example.org\"\n\
         client_id = \"studio\"\nclient_secret_file = \"/etc/openseat-studio/oidc\"\n\
         posix_name_from = \"attribute\"\nposix_name_claim = \"unix_name\"\n\
         uid_claim = \"uidNumber\"\ngid_claim = \"gidNumber\"\n\
         [[backends]]\nname = \"queue\"\nkind = \"external\"\nexecutable = \"/opt/queue\"\n";
    cluster(oidc).await
}

/// A sign-in of a person that proposes these numbers.
async fn signs_in(world: &World, user: UserId, uid: Option<u32>, gid: Option<u32>) {
    use openseat_studio_store::model::{NewSignIn, SignInSession, SignedInWith};
    use openseat_studio_store::repo::SignIns;
    use openseat_studio_types::identity::KeptName;
    let session = SignInSession {
        id: SignInSessionId::new(),
        user_id: user,
        method: SignInMethod::Oidc,
        created_at: NOW,
        auth_time: NOW,
        last_active_at: NOW,
        expires_at: NOW.plus(Duration::from_secs(3600)),
        ended_at: None,
        end_reason: None,
        groups: vec![],
        roles: BTreeSet::new(),
    };
    let new = NewSignIn {
        session,
        id_hash: Secret::random().unwrap().hash(),
        previous: None,
        group_administrator: false,
        most: 20,
        with: SignedInWith::External {
            account_key: "i|lena".into(),
            posix_names: vec![KeptName {
                from: "unix_name".into(),
                value: "lena".into(),
            }],
            proposed_uid: uid,
            proposed_gid: gid,
        },
    };
    world.store.create_sign_in(new, vec![], NOW).await.unwrap();
}

/// SIGN-12, step 3: the numbers of the sign-in, the groups of the owner
/// mapping, and nothing of the name service, which has another uid here.
#[tokio::test]
async fn a_provider_says_who_somebody_is_in_a_pod() {
    let mut world = numbered().await;
    let lena = user(&world, "lena", SignInMethod::Oidc, "i|lena").await;
    world.change(|a| a.name = "lena".into());
    world.accounts = (world.accounts.clone()).with_mapped_groups(Arc::new(Mapping(lena)));
    signs_in(&world, lena, Some(70001), Some(70000)).await;
    let found = on(&world, lena, "campus").await.unwrap();
    let wanted = PosixIdentity {
        uid: 70001,
        gid: 70000,
        groups: vec![71000],
        name: "lena".into(),
        home: "/home/openseat-studio/lena".into(),
        shell: "/bin/sh".into(),
    };
    assert_eq!(found, wanted);
    assert!(world.directory.1.lock().unwrap().is_empty());
    let pins = world.store.pins(lena).await.unwrap();
    assert_eq!(pins[0].account, wanted.account());
    assert_eq!(pins[0].source, IdentitySource::Directory);
    // The pin holds against another answer of the provider.
    signs_in(&world, lena, Some(70002), Some(70000)).await;
    let error = on(&world, lena, "campus").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::IdentityChanged);
}

/// AT-IDEN-08-8: a number that is missing is no account, whatever the name
/// service knows, and one that nobody may have is refused.
#[tokio::test]
async fn at_iden_08_8_a_missing_number_gives_no_account() {
    let mut world = numbered().await;
    let lena = user(&world, "lena", SignInMethod::Oidc, "i|lena").await;
    world.change(|a| a.name = "lena".into());
    world.accounts = (world.accounts.clone()).with_mapped_groups(Arc::new(Mapping(lena)));
    let code = async || on(&world, lena, "campus").await.unwrap_err().code;
    // Nobody has signed in yet.
    assert_eq!(code().await, ErrorCode::IdentityNoAccount);
    for (uid, gid, wanted) in [
        (None, Some(70000), ErrorCode::IdentityNoAccount),
        (Some(70001), None, ErrorCode::IdentityNoAccount),
        (Some(0), Some(70000), ErrorCode::IdentityUidRefused),
        (Some(65_534), Some(70000), ErrorCode::IdentityUidRefused),
        (Some(2_100_000_000), Some(1), ErrorCode::IdentityUidRefused),
    ] {
        signs_in(&world, lena, uid, gid).await;
        assert_eq!(code().await, wanted, "{uid:?} {gid:?}");
    }
    assert!(world.store.pins(lena).await.unwrap().is_empty());
}

/// KUBE-05: who has no entry is refused, and so is everybody where nobody
/// can read the mapping.
#[tokio::test]
async fn no_entry_in_the_mapping_is_a_conflict() {
    let mut world = numbered().await;
    let lena = user(&world, "lena", SignInMethod::Oidc, "i|lena").await;
    signs_in(&world, lena, Some(70001), Some(70000)).await;
    let error = on(&world, lena, "campus").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::IdentityDirectoryUnavailable);
    let others = Arc::new(Mapping(UserId::new()));
    world.accounts = world.accounts.clone().with_mapped_groups(others);
    let error = on(&world, lena, "campus").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::IdentityMappingConflict);
}

/// SIGN-14, the column of the external directory: the groups are those of
/// the name service, and none where it does not know the name.
#[tokio::test]
async fn a_program_of_the_operator_gets_the_groups_of_the_name_service() {
    let world = numbered().await;
    let lena = user(&world, "lena", SignInMethod::Oidc, "i|lena").await;
    signs_in(&world, lena, Some(70001), Some(70000)).await;
    let found = on(&world, lena, "queue").await.unwrap();
    assert_eq!((found.uid, found.gid), (70001, 70000));
    assert!(found.groups.is_empty());
    assert_eq!(found.home, PathBuf::from("/home/lena"));
    world.change(|a| {
        a.name = "lena".into();
        a.home = "/people/lena".into();
    });
    let found = on(&world, lena, "queue").await.unwrap();
    assert_eq!((found.uid, &found.groups[..]), (70001, &[27, 100][..]));
    assert_eq!(found.home, PathBuf::from("/people/lena"));
}
