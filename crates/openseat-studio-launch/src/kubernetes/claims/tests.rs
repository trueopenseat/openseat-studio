//! The claims against a small cluster in memory, and against a real one.

use super::*;
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use kube::client::Body;
use serde_json::Value;
use std::convert::Infallible;
use std::sync::Mutex;

mod real;

const NAMESPACE: &str = "sessions";

/// What goes wrong with every request of a method.
#[derive(Clone, Copy)]
enum Trouble {
    /// The cluster says no and does nothing.
    Answers(u16, &'static str),
    /// The same in these words.
    Says(u16, &'static str, &'static str),
    /// The request is lost on its way.
    IsLost,
    /// The cluster does it, and its answer is lost.
    LosesAnswer,
}

/// Makes a claim one that no session may have.
type Spoil = fn(&mut Value);

type Change = Box<dyn FnOnce(&mut State) + Send>;

/// The objects of a cluster, and what was asked of it.
#[derive(Default)]
struct State {
    claims: BTreeMap<String, Value>,
    pods: BTreeMap<String, Value>,
    volumes: Vec<String>,
    count: u64,
    /// The class of the claims does not let them grow.
    is_fixed: bool,
    trouble: Vec<(Method, Trouble)>,
    /// What another client does right before the first request of a method.
    before: Vec<(Method, Change)>,
    /// Every request but the reads, with its body.
    writes: Vec<(Method, String, Value)>,
}

fn status(code: u16, reason: &str) -> (u16, Value) {
    let text = format!("{reason} at 10.1.2.3");
    let status = json!({
        "kind": "Status", "apiVersion": "v1", "status": "Failure",
        "message": text, "reason": reason, "code": code,
    });
    (code, status)
}

impl State {
    fn next(&mut self) -> String {
        self.count += 1;
        self.count.to_string()
    }

    /// Makes an object as the cluster does.
    fn add(&mut self, mut claim: Value) -> Value {
        let id = self.next();
        claim["metadata"]["uid"] = json!(format!("uid-{id}"));
        claim["metadata"]["resourceVersion"] = json!(id);
        if claim["status"].is_null() {
            claim["status"] = json!({ "phase": "Pending" });
        }
        let name = claim["metadata"]["name"].as_str().unwrap().to_owned();
        self.claims.insert(name, claim.clone());
        claim
    }

    fn users(&self, claim: &str) -> usize {
        let names = |pod: &&Value| pod["spec"].to_string().contains(claim);
        self.pods.values().filter(names).count()
    }

    fn claim(&mut self, method: &Method, name: &str, body: &Value) -> (u16, Value) {
        let Some(there) = self.claims.get(name).cloned() else {
            return status(404, "NotFound");
        };
        match *method {
            Method::GET => (200, there),
            Method::PATCH => {
                if body["metadata"]["uid"] != there["metadata"]["uid"] {
                    return status(409, "Conflict");
                }
                if self.is_fixed {
                    return status(403, "Forbidden");
                }
                let mut now = there;
                now["spec"]["resources"]["requests"]["storage"] =
                    body["spec"]["resources"]["requests"]["storage"].clone();
                now["metadata"]["resourceVersion"] = json!(self.next());
                self.claims.insert(name.to_owned(), now.clone());
                (200, now)
            }
            Method::DELETE => {
                let wants = &body["preconditions"];
                if ["uid", "resourceVersion"]
                    .iter()
                    .any(|key| wants[key] != there["metadata"][key])
                {
                    return status(409, "Conflict");
                }
                if self.users(name) == 0 {
                    self.claims.remove(name);
                } else {
                    let now = self.claims.get_mut(name).unwrap();
                    now["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
                }
                (200, there)
            }
            _ => status(405, "MethodNotAllowed"),
        }
    }

    fn answer(&mut self, method: &Method, path: &str, query: &str, body: &Value) -> (u16, Value) {
        let of = |kind: &str| format!("/api/v1/namespaces/{NAMESPACE}/{kind}");
        // In pages, as they were asked for.
        let list = |kind: &str, items: Vec<Value>| {
            let number = |key: &str| {
                let mut members = query.split('&').filter_map(|m| m.split_once('='));
                let found = members.find(|(k, _)| *k == key);
                found.map(|(_, value)| value.parse::<usize>().unwrap())
            };
            let from = number("continue").unwrap_or(0);
            let to = from + number("limit").unwrap_or(items.len());
            let token = (to < items.len()).then(|| to.to_string());
            let items: Vec<_> = items.into_iter().skip(from).take(to - from).collect();
            let list = json!({
                "kind": kind, "apiVersion": "v1",
                "metadata": { "continue": token.unwrap_or_default() }, "items": items,
            });
            (200, list)
        };
        if path == of("pods") && *method == Method::GET {
            return list("PodList", self.pods.values().cloned().collect());
        }
        if let Some(name) = path.strip_prefix("/api/v1/persistentvolumes/") {
            return if self.volumes.iter().any(|v| v == name) {
                let meta = json!({
                    "kind": "PartialObjectMetadata", "apiVersion": "meta.k8s.io/v1",
                    "metadata": { "name": name },
                });
                (200, meta)
            } else {
                status(404, "NotFound")
            };
        }
        let claims = of("persistentvolumeclaims");
        match path.strip_prefix(&claims) {
            Some("") if *method == Method::GET => {
                let wanted = query.replace("%2F", "/").replace("%3D", "=");
                let wanted = wanted.replace("%2C", ",");
                let wanted = wanted.split_once("labelSelector=").unwrap().1.to_owned();
                let fits = |claim: &&Value| {
                    wanted.split('&').next().unwrap().split(',').all(|part| {
                        let labels = &claim["metadata"]["labels"];
                        match part.split_once('=') {
                            Some((key, value)) => labels[key] == value,
                            None => !labels[part].is_null(),
                        }
                    })
                };
                list(
                    "PersistentVolumeClaimList",
                    self.claims.values().filter(fits).cloned().collect(),
                )
            }
            Some("") if *method == Method::POST => {
                if self
                    .claims
                    .contains_key(body["metadata"]["name"].as_str().unwrap())
                {
                    return status(409, "AlreadyExists");
                }
                (201, self.add(body.clone()))
            }
            Some(name) if name.starts_with('/') => self.claim(method, &name[1..], body),
            _ => status(404, "NotFound"),
        }
    }
}

#[derive(Clone, Default)]
struct Cluster(Arc<Mutex<State>>, Arc<Homes>);

/// What the server keeps.
#[derive(Default)]
struct Homes(Mutex<BTreeMap<UserId, KeptHome>>);

impl StoredEvidence for Homes {
    fn newest<'a>(
        &'a self,
        _: &'a str,
    ) -> BoxFuture<'a, Result<Option<openseat_studio_types::kubernetes::evidence::NetworkEvidence>>>
    {
        Box::pin(async { Ok(None) })
    }

    fn home<'a>(&'a self, _: &'a str, owner: UserId) -> BoxFuture<'a, Result<Option<KeptHome>>> {
        Box::pin(async move { Ok(self.0.lock().unwrap().get(&owner).cloned()) })
    }

    fn keep_home<'a>(
        &'a self,
        _: &'a str,
        owner: UserId,
        home: KeptHome,
    ) -> BoxFuture<'a, Result<()>> {
        self.0.lock().unwrap().insert(owner, home);
        Box::pin(async { Ok(()) })
    }
}

impl Cluster {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    fn client(&self) -> kube::Client {
        let cluster = self.clone();
        let serve = move |request: Request<Body>| {
            let cluster = cluster.clone();
            async move {
                let (parts, body) = request.into_parts();
                let body = body.collect().await.unwrap().to_bytes();
                let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let query = parts.uri.query().unwrap_or_default().to_owned();
                let answer = cluster.serve(&parts.method, parts.uri.path(), &query, &body);
                let Some((code, value)) = answer else {
                    return std::future::pending().await;
                };
                let answer = Response::builder()
                    .status(StatusCode::from_u16(code).unwrap())
                    .body(Body::from(value.to_string().into_bytes()));
                Ok::<_, Infallible>(answer.unwrap())
            }
        };
        kube::Client::new(tower::service_fn(serve), NAMESPACE)
    }

    fn serve(
        &self,
        method: &Method,
        path: &str,
        query: &str,
        body: &Value,
    ) -> Option<(u16, Value)> {
        let mut state = self.state();
        if let Some(at) = state.before.iter().position(|(m, _)| m == method) {
            let (_, change) = state.before.remove(at);
            change(&mut state);
        }
        if *method != Method::GET {
            let write = (method.clone(), path.to_owned(), body.clone());
            state.writes.push(write);
        }
        let trouble = state.trouble.iter().find(|(m, _)| m == method);
        match trouble.map(|(_, trouble)| *trouble) {
            Some(Trouble::Answers(code, reason)) => Some(status(code, reason)),
            Some(Trouble::Says(code, reason, text)) => {
                let (code, mut answer) = status(code, reason);
                answer["message"] = json!(text);
                Some((code, answer))
            }
            Some(Trouble::IsLost) => None,
            Some(Trouble::LosesAnswer) => {
                state.answer(method, path, query, body);
                None
            }
            None => Some(state.answer(method, path, query, body)),
        }
    }

    fn claims(&self, installation: InstallationId) -> Claims {
        self.claims_for(installation, Duration::from_secs(20))
    }

    fn claims_for(&self, installation: InstallationId, time: Duration) -> Claims {
        Claims {
            client: self.client(),
            namespace: NAMESPACE.to_owned(),
            installation,
            deadline: Instant::now() + time,
            backend: "cluster".to_owned(),
            kept: self.1.clone(),
        }
    }

    fn trouble(&self, method: Method, trouble: Trouble) {
        self.state().trouble.push((method, trouble));
    }

    fn before(&self, method: Method, change: impl FnOnce(&mut State) + Send + 'static) {
        self.state().before.push((method, Box::new(change)));
    }

    fn writes(&self) -> Vec<Method> {
        self.state().writes.iter().map(|w| w.0.clone()).collect()
    }

    fn has(&self, name: &str) -> bool {
        self.state().claims.contains_key(name)
    }
}

fn gi(n: u32) -> Quantity {
    Quantity::parse(&format!("{n}Gi")).unwrap()
}

/// A claim as [`Claims::new_claim`] makes it, with a volume.
fn bound(installation: InstallationId, user: UserId) -> Value {
    json!({
        "metadata": { "name": home_claim(user), "namespace": NAMESPACE, "labels": {
            LABEL_INSTALLATION: installation, LABEL_USER: user,
        }},
        "spec": {
            "accessModes": ["ReadWriteOnce"], "storageClassName": "fast",
            "volumeMode": "Filesystem", "volumeName": format!("pvc-{user}"),
            "resources": { "requests": { "storage": "10Gi" } },
        },
        "status": { "phase": "Bound", "capacity": { "storage": "10Gi" } },
    })
}

fn pod(name: &str, claim: &str) -> Value {
    json!({
        "metadata": { "name": name },
        "spec": { "containers": [], "volumes": [
            { "name": "tmp", "emptyDir": {} },
            { "name": "home", "persistentVolumeClaim": { "claimName": claim } },
            { "name": "again", "persistentVolumeClaim": { "claimName": claim } },
        ]},
        "status": { "phase": "Succeeded" },
    })
}

/// A cluster with the bound claim of one person.
fn with_home() -> (Cluster, InstallationId, UserId) {
    let (cluster, installation, user) = (Cluster::default(), InstallationId::new(), UserId::new());
    cluster.state().add(bound(installation, user));
    (cluster, installation, user)
}

/// AT-STOR-02-2: the shape of the claim, and its reuse at a resume.
#[tokio::test]
async fn a_person_gets_one_claim_and_keeps_it() {
    let (cluster, installation, user) = (Cluster::default(), InstallationId::new(), UserId::new());
    let claims = cluster.claims(installation);
    let first = claims.prepare(user, "fast", &gi(10)).await.unwrap();
    assert_eq!(first, HomeCreator::Launcher);
    let again = claims.prepare(user, "fast", &gi(10)).await.unwrap();
    assert_eq!(again, HomeCreator::Existing);
    // Another class in the configuration is for later claims.
    let again = claims.prepare(user, "slow", &gi(10)).await.unwrap();
    assert_eq!(again, HomeCreator::Existing);

    let state = cluster.state();
    let [(method, _, body)] = &state.writes[..] else {
        panic!("{:?}", state.writes)
    };
    assert_eq!(*method, Method::POST);
    let expected = json!({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": format!("openseat-studio-home-{}", user.to_string().replace('-', "")),
            "namespace": NAMESPACE,
            "labels": {
                "studio.openseat.eu/installation-id": installation,
                "studio.openseat.eu/user-id": user,
            },
        },
        "spec": {
            "accessModes": ["ReadWriteOnce"], "storageClassName": "fast",
            "resources": { "requests": { "storage": "10Gi" } },
        },
    });
    assert_eq!(*body, expected);
}

/// A login name that is given again is another person, with another home.
#[tokio::test]
async fn a_new_person_with_an_old_name_gets_a_new_claim() {
    let (cluster, installation, old) = with_home();
    let new = UserId::new();
    let claims = cluster.claims(installation);
    let made = claims.prepare(new, "fast", &gi(10)).await.unwrap();
    assert_eq!(made, HomeCreator::Launcher);
    assert!(cluster.has(&home_claim(old)) && cluster.has(&home_claim(new)));
    // And the removal of the old one leaves the new one.
    claims.remove(old).await.unwrap();
    assert!(!cluster.has(&home_claim(old)) && cluster.has(&home_claim(new)));
}

/// AT-STOR-02-3, the claim with the labels of somebody else.
#[tokio::test]
async fn a_claim_that_is_not_ours_is_never_taken_nor_removed() {
    let (installation, user) = (InstallationId::new(), UserId::new());
    let mut unlabelled = bound(installation, user);
    unlabelled["metadata"]["labels"] = Value::Null;
    let mut of_another = bound(installation, user);
    of_another["metadata"]["labels"][LABEL_USER] = json!(UserId::new());
    let foreign = bound(InstallationId::new(), user);
    for claim in [unlabelled, of_another, foreign] {
        let cluster = Cluster::default();
        let there = cluster.state().add(claim);
        let claims = cluster.claims(installation);
        let error = claims.prepare(user, "fast", &gi(20)).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::IdentityHomeNotOwned);
        assert!(error.message.contains(&home_claim(user)), "{error}");
        let error = claims.remove(user).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::StorageCleanupRefused);
        assert_eq!(claims.list().await.unwrap(), []);
        let state = cluster.state();
        assert!(state.writes.is_empty(), "{:?}", state.writes);
        assert_eq!(state.claims[&home_claim(user)], there);
    }
}

#[tokio::test]
async fn of_two_starts_at_once_the_later_one_judges_the_claim_of_the_first() {
    let (installation, user) = (InstallationId::new(), UserId::new());
    let cluster = Cluster::default();
    cluster.before(Method::POST, move |state| {
        state.add(bound(installation, user));
    });
    let claims = cluster.claims(installation);
    let got = claims.prepare(user, "fast", &gi(10)).await.unwrap();
    assert_eq!(got, HomeCreator::Existing);

    let cluster = Cluster::default();
    cluster.before(Method::POST, move |state| {
        state.add(bound(InstallationId::new(), user));
    });
    let claims = cluster.claims(installation);
    let error = claims.prepare(user, "fast", &gi(10)).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::IdentityHomeNotOwned);
}

/// AT-STOR-02-2: a claim grows where the class lets it, and never shrinks.
#[tokio::test]
async fn a_claim_only_grows() {
    let size_of = |cluster: &Cluster, user| {
        let state = cluster.state();
        state.claims[&home_claim(user)]["spec"]["resources"]["requests"]["storage"].clone()
    };
    let (cluster, installation, user) = with_home();
    let claims = cluster.claims(installation);
    let same = Quantity::parse("10240Mi").unwrap();
    for size in [gi(5), same, gi(10)] {
        claims.prepare(user, "fast", &size).await.unwrap();
        assert!(cluster.writes().is_empty());
    }
    claims.prepare(user, "fast", &gi(20)).await.unwrap();
    assert_eq!(cluster.writes(), [Method::PATCH]);
    assert_eq!(size_of(&cluster, user), "20Gi");
    // One field, of the claim that was judged.
    let patch = json!({
        "metadata": { "uid": "uid-1" },
        "spec": { "resources": { "requests": { "storage": "20Gi" } } },
    });
    assert_eq!(cluster.state().writes[0].2, patch);

    let (cluster, installation, user) = with_home();
    cluster.state().is_fixed = true;
    let claims = cluster.claims(installation);
    let got = claims.prepare(user, "fast", &gi(20)).await.unwrap();
    assert_eq!(got, HomeCreator::Existing);
    assert_eq!(size_of(&cluster, user), "10Gi");

    // The cluster changes no claim that has no volume yet.
    let cluster = Cluster::default();
    let claims = cluster.claims(installation);
    claims.prepare(user, "fast", &gi(10)).await.unwrap();
    claims.prepare(user, "fast", &gi(20)).await.unwrap();
    assert_eq!(cluster.writes(), [Method::POST]);

    // Nobody knows whether this one was understood.
    let (cluster, installation, user) = with_home();
    cluster.trouble(Method::PATCH, Trouble::Answers(500, "InternalError"));
    let claims = cluster.claims(installation);
    let error = claims.prepare(user, "fast", &gi(20)).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
}

#[tokio::test]
async fn a_claim_that_cannot_be_a_home_is_refused_and_left() {
    let (installation, user) = (InstallationId::new(), UserId::new());
    let changes: [(&str, Spoil); 6] = [
        ("is being deleted", |c| {
            c["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
        }),
        ("has lost its volume", |c| {
            c["status"]["phase"] = json!("Lost")
        }),
        ("access mode", |c| {
            c["spec"]["accessModes"] = json!(["ReadWriteMany"])
        }),
        ("access mode", |c| {
            c["spec"]["accessModes"] = json!(["ReadWriteOnce", "ReadWriteMany"]);
        }),
        ("no file system", |c| {
            c["spec"]["volumeMode"] = json!("Block")
        }),
        ("no storage class", |c| {
            c["spec"]["storageClassName"] = Value::Null
        }),
    ];
    for (why, change) in changes {
        let cluster = Cluster::default();
        let mut claim = bound(installation, user);
        change(&mut claim);
        cluster.state().add(claim);
        let claims = cluster.claims(installation);
        let error = claims.prepare(user, "fast", &gi(20)).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::IdentityHomeMissing, "{why}");
        assert!(error.message.contains(why), "{error}");
        assert!(cluster.writes().is_empty(), "{why}");
    }
}

#[tokio::test]
async fn a_claim_that_the_cluster_does_not_make_is_no_home() {
    let (installation, user) = (InstallationId::new(), UserId::new());
    let cluster = Cluster::default();
    cluster.trouble(Method::POST, Trouble::Answers(403, "Forbidden"));
    let claims = cluster.claims(installation);
    let error = claims.prepare(user, "fast", &gi(10)).await.unwrap_err();
    // There never was a home, so none is missing. The operator reads why, and
    // the person the code and the name of the claim.
    assert_eq!(error.code, ErrorCode::LauncherStartFailed);
    assert!(error.message.contains("Forbidden at 10.1.2.3"), "{error:?}");
    assert_eq!(error.detail["claim"], home_claim(user));
    assert!(!format!("{:?}", error.detail).contains("10.1.2.3"));

    // Its answer is lost. The next try finds what the first one made.
    let cluster = Cluster::default();
    cluster.trouble(Method::POST, Trouble::LosesAnswer);
    let claims = cluster.claims_for(installation, Duration::from_millis(300));
    let error = claims.prepare(user, "fast", &gi(10)).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    let claims = cluster.claims(installation);
    let got = claims.prepare(user, "fast", &gi(10)).await.unwrap();
    assert_eq!(got, HomeCreator::Existing);
    assert_eq!(cluster.writes(), [Method::POST]);

    // A cluster that cannot be read gets no new claim.
    for trouble in [
        Trouble::Answers(500, "InternalError"),
        Trouble::Answers(401, "Unauthorized"),
        Trouble::Answers(403, "Forbidden"),
        Trouble::IsLost,
    ] {
        let cluster = Cluster::default();
        cluster.trouble(Method::GET, trouble);
        let claims = cluster.claims_for(installation, Duration::from_millis(300));
        let error = claims.prepare(user, "fast", &gi(10)).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherUnavailable);
        assert!(cluster.writes().is_empty());
    }
}

/// The quota of the namespace, a change that met another one, and a right that
/// the Studio lacks are three things, and none of them is a missing home.
#[tokio::test]
async fn a_claim_that_is_refused_says_why() {
    let user = UserId::new();
    let quota = "persistentvolumeclaims \"x\" is forbidden: exceeded quota: q, requested: \
        persistentvolumeclaims=1, used: persistentvolumeclaims=0, limited: persistentvolumeclaims=0";
    let met = "Operation cannot be fulfilled on resourcequotas \"q\": the object has been modified; \
        please apply your changes to the latest version and try again";
    let right = "persistentvolumeclaims is forbidden: User \"system:serviceaccount:studio:control\" \
        cannot create resource \"persistentvolumeclaims\" in API group \"\" in the namespace \"x\"";
    for (code, reason, text, wanted, words) in [
        (
            403,
            "Forbidden",
            quota,
            ErrorCode::LauncherStartFailed,
            "has no room",
        ),
        (
            409,
            "Conflict",
            met,
            ErrorCode::LauncherUnavailable,
            "resourcequotas",
        ),
        (
            403,
            "Forbidden",
            right,
            ErrorCode::LauncherUnavailable,
            "can-i.sh",
        ),
    ] {
        let cluster = Cluster::default();
        cluster.trouble(Method::POST, Trouble::Says(code, reason, text));
        let claims = cluster.claims(InstallationId::new());
        let error = claims.prepare(user, "fast", &gi(10)).await.unwrap_err();
        assert_eq!(error.code, wanted, "{text}");
        assert!(error.message.contains(words), "{error}");
        let lacks = error.detail.get("reason").and_then(Value::as_str);
        let lacks = lacks == Some("kubernetes.role_insufficient");
        assert_eq!(lacks, text == right, "{error:?}");
    }
}

/// HOME-02: a claim that somebody deleted is missed. An empty home in its
/// place would look as if all files were lost.
#[tokio::test]
async fn a_home_that_is_gone_is_not_made_anew() {
    let (installation, user) = (InstallationId::new(), UserId::new());
    let cluster = Cluster::default();
    let claims = cluster.claims(installation);
    let name = home_claim(user);
    claims.prepare(user, "fast", &gi(10)).await.unwrap();
    // Gone before anybody saw a volume.
    let made = cluster.state().claims.remove(&name).unwrap();
    let error = claims.prepare(user, "fast", &gi(10)).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::IdentityHomeMissing);
    assert!(error.message.contains("Released"), "{error}");
    // And after a start that saw the one that it had.
    cluster.state().claims.insert(name.clone(), made);
    cluster.state().claims.get_mut(&name).unwrap()["spec"]["volumeName"] = json!("pvc-7");
    claims.prepare(user, "fast", &gi(10)).await.unwrap();
    cluster.state().claims.remove(&name);
    let error = claims.prepare(user, "fast", &gi(10)).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::IdentityHomeMissing);
    assert_eq!(error.detail["claim"], name);
    assert_eq!(error.detail["volume"], "pvc-7");
    assert!(error.message.contains("pvc-7"), "{error}");
    assert_eq!(cluster.writes(), [Method::POST]);

    // An operator makes it again for the volume, and it is the home.
    cluster.state().add(bound(installation, user));
    let got = claims.prepare(user, "fast", &gi(10)).await.unwrap();
    assert_eq!(got, HomeCreator::Existing);
    let kept = cluster.1.0.lock().unwrap()[&user].clone();
    assert_eq!(kept.volume, Some(format!("pvc-{user}")));
    // Or an administrator gives the word for a new one.
    cluster.state().claims.remove(&name);
    cluster.1.0.lock().unwrap().remove(&user);
    let got = claims.prepare(user, "fast", &gi(10)).await.unwrap();
    assert_eq!(got, HomeCreator::Launcher);
}

/// The cluster may change what it is given, and a claim without the labels
/// could never be told from another.
#[tokio::test]
async fn a_new_claim_is_judged_as_the_cluster_made_it() {
    let (installation, user) = (InstallationId::new(), UserId::new());
    let cluster = Cluster::default();
    let claims = cluster.claims(installation);
    let mut made = claims.new_claim(user, "fast", &gi(10));
    claims.judge(&made, user).unwrap();
    made.metadata.labels = None;
    let error = claims.judge(&made, user).unwrap_err();
    assert_eq!(error.code, ErrorCode::IdentityHomeNotOwned);
}

/// Step 7 in directory mode.
#[tokio::test]
async fn the_shared_claim_is_looked_at_and_never_made() {
    let cluster = Cluster::default();
    let claims = cluster.claims(InstallationId::new());
    let error = claims.require_shared("homes").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::IdentityHomeMissing);
    let shared = json!({
        "metadata": { "name": "homes" }, "spec": { "accessModes": ["ReadWriteMany"] },
    });
    cluster.state().add(shared);
    let got = claims.require_shared("homes").await.unwrap();
    assert_eq!(got, HomeCreator::Existing);
    cluster.state().claims.get_mut("homes").unwrap()["status"]["phase"] = json!("Lost");
    assert!(claims.require_shared("homes").await.is_err());
    assert!(cluster.writes().is_empty());
}

/// AT-STOR-04-1, what the report of the storage is made from.
#[tokio::test]
async fn the_list_has_the_homes_of_this_installation_with_what_uses_them() {
    let (cluster, installation, ada) = with_home();
    let bob = UserId::new();
    {
        let mut state = cluster.state();
        let mut new = bound(installation, bob);
        new["spec"]["volumeName"] = Value::Null;
        new["status"] = json!({ "phase": "Pending" });
        new["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
        state.add(new);
        state.add(bound(InstallationId::new(), UserId::new()));
        // Copies with the labels of a home. A removal would take the original.
        let mut copy = bound(installation, ada);
        copy["metadata"]["name"] = json!("backup-of-ada");
        state.add(copy);
        let mut odd = bound(installation, UserId::new());
        odd["metadata"]["labels"][LABEL_USER] = json!("ada");
        state.add(odd);
        for name in ["backup", "s-1"] {
            state.pods.insert(name.into(), pod(name, &home_claim(ada)));
        }
        state
            .pods
            .insert("other".into(), pod("other", "backup-of-ada"));
    }
    let mut homes = cluster.claims(installation).list().await.unwrap();
    homes.sort_by_key(|home| home.is_terminating);
    let expected = [
        HomeClaim {
            name: home_claim(ada),
            user: ada,
            volume: Some(format!("pvc-{ada}")),
            capacity: Some(gi(10)),
            pods: vec!["backup".into(), "s-1".into()],
            is_terminating: false,
        },
        HomeClaim {
            name: home_claim(bob),
            user: bob,
            volume: None,
            capacity: None,
            pods: vec![],
            is_terminating: true,
        },
    ];
    assert_eq!(homes, expected);
    cluster.trouble(Method::GET, Trouble::Answers(500, "InternalError"));
    let error = cluster.claims(installation).list().await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
}

/// AT-STOR-04-3, the part of the claim.
#[tokio::test]
async fn a_removal_takes_the_claim_that_was_judged_and_no_other() {
    let (cluster, installation, user) = with_home();
    let other = UserId::new();
    cluster.state().add(bound(installation, other));
    cluster.claims(installation).remove(user).await.unwrap();
    assert!(!cluster.has(&home_claim(user)) && cluster.has(&home_claim(other)));
    let state = cluster.state();
    let [(method, path, body)] = &state.writes[..] else {
        panic!("{:?}", state.writes)
    };
    assert_eq!(*method, Method::DELETE);
    assert!(path.ends_with(&home_claim(user)));
    let judged = json!({ "uid": "uid-1", "resourceVersion": "1" });
    assert_eq!(body["preconditions"], judged);
}

/// AT-STOR-04-2 and NT-HOME-03a: any pod keeps a claim, whatever its state.
#[tokio::test]
async fn a_claim_in_use_is_not_deleted() {
    let (cluster, installation, user) = with_home();
    let name = home_claim(user);
    cluster
        .state()
        .pods
        .insert("backup".into(), pod("backup", &name));
    let error = cluster.claims(installation).remove(user).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StorageCleanupRefused);
    assert!(error.message.contains("backup"), "{error}");
    assert!(cluster.writes().is_empty());

    // The pod is on the last page of many.
    let (cluster, installation, user) = with_home();
    for i in 0..250 {
        let name = format!("a-{i}");
        cluster
            .state()
            .pods
            .insert(name.clone(), pod(&name, "another"));
    }
    let last = pod("z", &home_claim(user));
    cluster.state().pods.insert("z".into(), last);
    let error = cluster.claims(installation).remove(user).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StorageCleanupRefused);
    assert!(cluster.has(&home_claim(user)));

    // Nobody can say that no pod uses it.
    let (cluster, installation, user) = with_home();
    cluster.before(Method::GET, |state| {
        let no = Trouble::Answers(500, "InternalError");
        state.before.push((
            Method::GET,
            Box::new(move |state| state.trouble.push((Method::GET, no))),
        ));
    });
    let error = cluster.claims(installation).remove(user).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    assert!(cluster.writes().is_empty());
}

/// A pod that comes in the last moment keeps its volume, for the cluster
/// holds the claim. The next try ends what this one began.
#[tokio::test]
async fn a_removal_that_was_cut_is_ended_by_the_next_one() {
    let (cluster, installation, user) = with_home();
    let name = home_claim(user);
    let late = pod("late", &name);
    cluster.before(Method::DELETE, move |state| {
        state.pods.insert("late".into(), late);
    });
    let short = Duration::from_millis(500);
    for _ in 0..2 {
        let claims = cluster.claims_for(installation, short);
        let error = claims.remove(user).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::StorageCleanupFailed);
        assert!(error.message.contains("late"), "{error}");
        assert!(cluster.has(&name));
        assert!(claims.list().await.unwrap()[0].is_terminating);
    }
    // One order to delete, and nobody touched what protects the claim.
    assert_eq!(cluster.writes(), [Method::DELETE]);
    let claims = cluster.claims(installation);
    let ends = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut state = cluster.state();
        state.pods.clear();
        state.claims.remove(&name);
    };
    let (removed, ()) = tokio::join!(claims.remove(user), ends);
    removed.unwrap();
    // The Studio ended before it could write that down.
    claims.remove(user).await.unwrap();
    assert_eq!(cluster.writes(), [Method::DELETE]);
}

#[tokio::test]
async fn a_claim_that_changes_while_it_is_judged_stays() {
    let (cluster, installation, user) = with_home();
    let name = home_claim(user);
    let changed = name.clone();
    cluster.before(Method::DELETE, move |state| {
        let version = state.next();
        state.claims.get_mut(&changed).unwrap()["metadata"]["resourceVersion"] = json!(version);
    });
    let error = cluster.claims(installation).remove(user).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StorageCleanupRefused);
    assert!(cluster.has(&name));

    // Another claim took the name while the old one went. It is not waited
    // for and not deleted.
    let (cluster, installation, user) = with_home();
    cluster.before(Method::DELETE, move |state| {
        state.before.push((
            Method::GET,
            Box::new(move |state| {
                state.add(bound(installation, user));
            }),
        ));
    });
    cluster.claims(installation).remove(user).await.unwrap();
    assert!(cluster.has(&home_claim(user)));
    assert_eq!(cluster.writes(), [Method::DELETE]);
}

#[tokio::test]
async fn a_deletion_without_an_answer_is_judged_by_the_claim() {
    let short = Duration::from_millis(500);
    let (cluster, installation, user) = with_home();
    cluster.trouble(Method::DELETE, Trouble::LosesAnswer);
    let claims = cluster.claims_for(installation, short);
    claims.remove(user).await.unwrap();
    assert!(!cluster.has(&home_claim(user)));

    for trouble in [
        Trouble::IsLost,
        Trouble::Answers(500, "InternalError"),
        Trouble::Answers(403, "Forbidden"),
    ] {
        let (cluster, installation, user) = with_home();
        cluster.trouble(Method::DELETE, trouble);
        let claims = cluster.claims_for(installation, short);
        let error = claims.remove(user).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::StorageCleanupFailed);
        assert!(cluster.has(&home_claim(user)));
    }

    // Somebody else gave the same order a moment before.
    let (cluster, installation, user) = with_home();
    let name = home_claim(user);
    cluster.before(Method::DELETE, move |state| {
        let version = json!(state.next());
        let claim = state.claims.get_mut(&name).unwrap();
        claim["metadata"]["resourceVersion"] = version;
        claim["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
    });
    let claims = cluster.claims_for(installation, short);
    let error = claims.remove(user).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StorageCleanupFailed);
}

/// AT-STOR-04-4, what the cluster says of a volume that was left.
#[tokio::test]
async fn a_volume_is_gone_only_when_the_cluster_says_so() {
    let cluster = Cluster::default();
    cluster.state().volumes.push("pvc-1".into());
    let short = Duration::from_millis(200);
    let claims = cluster.claims_for(InstallationId::new(), short);
    assert_eq!(claims.volume("pvc-1").await, Ok(VolumeState::Present));
    assert_eq!(claims.volume("pvc-2").await, Ok(VolumeState::Gone));
    for bad in ["", "../pods", "a/b", "pvc-1?x"] {
        assert!(claims.volume(bad).await.is_err(), "{bad}");
    }
    cluster.trouble(Method::GET, Trouble::Answers(403, "Forbidden"));
    assert_eq!(claims.volume("pvc-2").await, Ok(VolumeState::NotPermitted));
    cluster.state().trouble.clear();
    cluster.trouble(Method::GET, Trouble::IsLost);
    let error = claims.volume("pvc-2").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
}

const DIRECTORY: &str = r#"
[server]
host = "studio.example.com"
[content]
domain = "content.example.org"
[agent]
url = "https://studio.example.com/api/v1/agent/connect"
trust_anchor = "/ca.pem"
[[backends]]
name = "cluster"
kind = "kubernetes"
default = true
identity_mode = "directory"
session_namespace = "sessions"
shared_home_claim = "homes"
shared_home_servers = ["192.0.2.7"]
agent_image = "registry.example.com/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#;

/// NT-HOME-03d, the part of the launcher. It does not even ask the cluster,
/// which cannot be reached here.
#[tokio::test]
async fn nothing_is_removed_in_directory_mode() {
    let config = Config::parse(DIRECTORY).unwrap();
    let evidence = Arc::new(crate::kubernetes::NoEvidence);
    let backends =
        Backends::from_config(&config, InstallationId::new(), "/nowhere".into(), evidence);
    let (_, launcher) = backends.kubernetes().next().unwrap();
    let identity = PosixIdentity {
        uid: 70001,
        gid: 70001,
        groups: vec![],
        name: "ada".into(),
        home: "/home/ada".into(),
        shell: "/bin/sh".into(),
    };
    let now = openseat_studio_types::time::Timestamp::parse("2026-01-01T00:00:00.000Z").unwrap();
    let request = openseat_studio_types::id::RequestId::new();
    let right = HomeRemovalAuthority::for_deleted_user(&identity, UserId::new(), request, now);
    let deadline = Instant::now() + Duration::from_secs(1);
    let error = Launcher::remove_home(launcher, identity, right, deadline)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::StorageCleanupRefused);
}
