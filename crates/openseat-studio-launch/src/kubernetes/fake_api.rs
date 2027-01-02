//! A small server of the Kubernetes API in memory, for unit tests. It knows
//! what the Studio asks for and no more: objects of any kind by their path,
//! labels, pages, dry runs, preconditions and the errors of all of these. A
//! test says when an answer fails, comes cut off or never comes.
//!
//! It is a stand-in. What a real cluster does, the tests against one show.

use bytes::Bytes;
use k8s_openapi::jiff::fmt::rfc2822::DateTimePrinter;
use k8s_openapi::jiff::{SignedDuration, Timestamp as Moment};
use kube::client::Body;
use openseat_studio_types::time::{Clock, SystemClock, Timestamp};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

type BoxError = Box<dyn std::error::Error + Send + Sync>;
/// The resource, the namespace (empty for none) and the name.
type Key = (String, String, String);
type Change = Arc<dyn Fn(&mut Value) + Send + Sync>;

/// What goes wrong with a request.
#[derive(Clone, Debug)]
pub enum Fault {
    /// The API refuses it: the code, the reason and the message.
    Refused(u16, &'static str, &'static str),
    /// Something between answers with a page that is no answer of the API.
    Proxy(u16),
    /// No connection.
    Unreachable,
    /// The request is done, and its answer is lost.
    Lost,
    /// The answer ends in the middle.
    Cut,
    /// No answer ever comes.
    Silent,
}

struct Rule {
    method: &'static str,
    path: String,
    fault: Fault,
    /// How many requests go well first.
    after: usize,
    /// How many fail then.
    times: usize,
}

/// One request that came.
#[derive(Clone, Debug)]
pub struct Asked {
    pub method: String,
    pub path: String,
    pub query: String,
    pub body: Value,
}

#[derive(Default)]
struct State {
    objects: BTreeMap<Key, Value>,
    logs: BTreeMap<(String, String), String>,
    counter: u64,
    rules: Vec<Rule>,
    asked: Vec<Asked>,
    version: Value,
    /// What the admission of the cluster does to a new object.
    admission: Option<Change>,
    /// What the kubelet does to a new pod at once.
    kubelet: Option<Change>,
    /// How many seconds its clock is ahead of the own one.
    clock: i64,
    /// Who the Studio is there.
    myself: Value,
    /// A deleted pod stays until a test removes it.
    holds_pods: bool,
}

/// The server. A clone is the same one.
#[derive(Clone)]
pub struct FakeApi(Arc<Mutex<State>>);

/// A status of the API that says no.
fn failure(code: u16, reason: &str, message: &str, name: &str) -> (u16, Value) {
    let status = json!({
        "kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
        "message": message, "reason": reason, "code": code, "details": {"name": name},
    });
    (code, status)
}

/// The parts of a path behind the version of the API.
struct Path {
    key: Key,
    /// `log`, for one.
    part: String,
}

impl Path {
    fn read(path: &str) -> Option<Self> {
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        let rest = match parts.as_slice() {
            ["api", _, rest @ ..] | ["apis", _, _, rest @ ..] => rest,
            _ => return None,
        };
        let (namespace, rest) = match rest {
            ["namespaces", namespace, rest @ ..] if !rest.is_empty() => (*namespace, rest),
            rest => ("", rest),
        };
        let part = |at: usize| (*rest.get(at).unwrap_or(&"")).to_owned();
        Some(Self {
            key: (part(0), namespace.to_owned(), part(1)),
            part: part(2),
        })
    }
}

fn query(text: &str) -> BTreeMap<String, String> {
    let decode = |text: &str| {
        let mut out = Vec::new();
        let mut bytes = text.bytes();
        while let Some(b) = bytes.next() {
            out.push(match b {
                b'+' => b' ',
                b'%' => {
                    let digits: Vec<u8> = bytes.by_ref().take(2).collect();
                    u8::from_str_radix(std::str::from_utf8(&digits).unwrap(), 16).unwrap()
                }
                other => other,
            });
        }
        String::from_utf8(out).unwrap()
    };
    let pairs = text.split('&').filter_map(|pair| pair.split_once('='));
    pairs.map(|(k, v)| (decode(k), decode(v))).collect()
}

fn text_at<'a>(object: &'a Value, path: &str) -> &'a str {
    object.pointer(path).and_then(Value::as_str).unwrap_or("")
}

/// `a=b`, `a!=b` and `a`, with commas between them.
fn is_selected(object: &Value, labels: &str, fields: &str) -> bool {
    let holds = |selector: &str, value: &dyn Fn(&str) -> Option<String>| {
        let mut parts = selector.split(',').filter(|p| !p.is_empty());
        parts.all(|part| {
            if let Some((name, other)) = part.split_once("!=") {
                return value(name).as_deref() != Some(other);
            }
            match part.split_once('=') {
                Some((name, wanted)) => {
                    value(name).as_deref() == Some(wanted.trim_start_matches('='))
                }
                None => value(part).is_some(),
            }
        })
    };
    let label = |name: &str| {
        let all = object.pointer("/metadata/labels")?;
        Some(all.get(name)?.as_str()?.to_owned())
    };
    let field = |name: &str| {
        let value = object.pointer(&format!("/{}", name.replace('.', "/")))?;
        Some(value.as_str()?.to_owned())
    };
    holds(labels, &label) && holds(fields, &field)
}

impl State {
    fn next(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }

    /// Whether a role gives the Studio this right. Each role that is there
    /// counts as bound to it, and a question without a namespace is one for
    /// all of them.
    fn allows(&self, asked: &Value) -> bool {
        let text = |name: &str| asked[name].as_str().unwrap_or_default();
        let sub = text("subresource");
        let resource = match sub {
            "" => text("resource").to_owned(),
            sub => format!("{}/{sub}", text("resource")),
        };
        let has = |list: &Value, wanted: &str| {
            let mut all = list.as_array().into_iter().flatten();
            all.any(|one| one == "*" || one == wanted)
        };
        let gives = |rule: &Value| {
            has(&rule["verbs"], text("verb"))
                && has(&rule["apiGroups"], text("group"))
                && has(&rule["resources"], &resource)
                && (rule["resourceNames"].is_null() || has(&rule["resourceNames"], text("name")))
        };
        let roles = self.objects.iter().filter(|(key, _)| {
            key.0 == "clusterroles" || (key.0 == "roles" && key.1 == text("namespace"))
        });
        let rules = roles.filter_map(|(_, role)| role["rules"].as_array());
        rules.flatten().any(gives)
    }

    /// The first rule for this request, where its turn has come.
    fn fault(&mut self, method: &str, path: &str) -> Option<Fault> {
        let fits = |r: &&mut Rule| r.method == method && path.contains(&r.path) && r.times > 0;
        let rule = self.rules.iter_mut().find(fits)?;
        if rule.after > 0 {
            rule.after -= 1;
            return None;
        }
        rule.times = rule.times.saturating_sub(1);
        Some(rule.fault.clone())
    }

    fn answer(&mut self, asked: &Asked) -> (u16, Value) {
        if asked.path == "/version" {
            return (200, self.version.clone());
        }
        if asked.path.ends_with("/selfsubjectreviews") {
            let status = json!({"userInfo": self.myself});
            return (201, json!({"metadata": {}, "status": status}));
        }
        if asked.path.ends_with("/selfsubjectaccessreviews") {
            let attributes = &asked.body["spec"]["resourceAttributes"];
            let status = json!({"allowed": self.allows(attributes)});
            return (201, json!({"metadata": {}, "spec": {}, "status": status}));
        }
        let Some(Path { key, part }) = Path::read(&asked.path) else {
            return failure(404, "NotFound", "there is no such path", "");
        };
        let query = query(&asked.query);
        if part == "log" {
            return self.log(&key, &query);
        }
        let missing = || {
            let message = format!("{} \"{}\" not found", key.0, key.2);
            failure(404, "NotFound", &message, &key.2)
        };
        let stored = self.objects.get(&key).cloned();
        match (asked.method.as_str(), stored) {
            ("GET", _) if key.2.is_empty() => self.list(&key, &query),
            ("GET", Some(object)) => (200, object),
            ("POST", _) => self.create(&key, asked.body.clone(), query.contains_key("dryRun")),
            ("PUT", Some(old)) => self.replace(key, &old, asked.body.clone()),
            ("DELETE", Some(old)) => self.delete(key, old, &asked.body),
            ("GET" | "PUT" | "DELETE", None) => missing(),
            _ => failure(405, "MethodNotAllowed", "the fake does not know this", ""),
        }
    }

    fn list(&mut self, key: &Key, query: &BTreeMap<String, String>) -> (u16, Value) {
        let get = |name: &str| query.get(name).map_or("", String::as_str);
        let (labels, fields) = (get("labelSelector"), get("fieldSelector"));
        let after = get("continue");
        let limit = get("limit").parse().unwrap_or(usize::MAX);
        let mut found = self.objects.iter().filter(|((kind, namespace, name), o)| {
            *kind == key.0
                && (key.1.is_empty() || *namespace == key.1)
                && (after.is_empty() || name.as_str() > after)
                && is_selected(o, labels, fields)
        });
        let items: Vec<_> = found.by_ref().take(limit).collect();
        let mut meta = json!({"resourceVersion": self.counter.to_string()});
        if found.next().is_some()
            && let Some(((_, _, last), _)) = items.last()
        {
            meta["continue"] = json!(last);
        }
        let items: Vec<_> = items.into_iter().map(|(_, o)| o.clone()).collect();
        let list = json!({"kind": "List", "apiVersion": "v1", "metadata": meta, "items": items});
        (200, list)
    }

    fn create(&mut self, key: &Key, mut object: Value, is_dry: bool) -> (u16, Value) {
        let name = text_at(&object, "/metadata/name").to_owned();
        let key = (key.0.clone(), key.1.clone(), name);
        if key.0 == "pods" {
            defaults(&mut object);
        }
        if let Some(admission) = self.admission.clone() {
            admission(&mut object);
            if let Some(why) = object["refused"].as_str() {
                return failure(403, "Forbidden", why, &key.2);
            }
        }
        if !is_dry && self.objects.contains_key(&key) {
            let message = format!("{} \"{}\" already exists", key.0, key.2);
            return failure(409, "AlreadyExists", &message, &key.2);
        }
        let id = self.next();
        object["metadata"]["uid"] = json!(format!("00000000-0000-4000-8000-{id:012x}"));
        object["metadata"]["resourceVersion"] = json!(id.to_string());
        object["metadata"]["namespace"] = json!(key.1);
        object["metadata"]["creationTimestamp"] = json!(now());
        if !is_dry {
            let mut stored = object.clone();
            if key.0 == "pods"
                && let Some(kubelet) = self.kubelet.clone()
            {
                kubelet(&mut stored);
            }
            self.objects.insert(key, stored);
        }
        (201, object)
    }

    fn replace(&mut self, key: Key, old: &Value, mut object: Value) -> (u16, Value) {
        let version = text_at(&object, "/metadata/resourceVersion");
        if !version.is_empty() && version != text_at(old, "/metadata/resourceVersion") {
            return failure(409, "Conflict", "the object has been modified", &key.2);
        }
        let id = self.next();
        for kept in ["uid", "creationTimestamp", "namespace"] {
            object["metadata"][kept] = old["metadata"][kept].clone();
        }
        object["metadata"]["resourceVersion"] = json!(id.to_string());
        self.objects.insert(key, object.clone());
        (200, object)
    }

    fn delete(&mut self, key: Key, mut old: Value, options: &Value) -> (u16, Value) {
        let wanted = text_at(options, "/preconditions/uid");
        if !wanted.is_empty() && wanted != text_at(&old, "/metadata/uid") {
            let message = "Precondition failed: UID in precondition differs";
            return failure(409, "Conflict", message, &key.2);
        }
        if key.0 == "pods" && self.holds_pods {
            old["metadata"]["deletionTimestamp"] = json!(now());
            self.objects.insert(key, old.clone());
        } else {
            self.objects.remove(&key);
        }
        (200, old)
    }

    /// The text of a container, with the lines of the time and the tail that
    /// were asked for. The time stands before each line, as in the cluster.
    fn log(&self, key: &Key, query: &BTreeMap<String, String>) -> (u16, Value) {
        let container = query.get("container").cloned().unwrap_or_default();
        let Some(text) = self.logs.get(&(key.2.clone(), container)) else {
            return failure(
                400,
                "BadRequest",
                "the container is waiting to start",
                &key.2,
            );
        };
        let since = query.get("sinceTime").map_or("", String::as_str);
        let second = |line: &str| line.get(..19).unwrap_or("").to_owned();
        let mut lines: Vec<&str> = text.split_inclusive('\n').collect();
        lines.retain(|l| since.is_empty() || second(l) >= second(since));
        if let Some(tail) = query.get("tailLines").and_then(|t| t.parse().ok()) {
            lines = lines.split_off(lines.len().saturating_sub(tail));
        }
        (200, Value::String(lines.concat()))
    }
}

/// Whole seconds, as the cluster writes them.
fn now() -> String {
    let text = SystemClock.now().to_string();
    format!("{}Z", text.split('.').next().unwrap())
}

/// An amount as the API writes it: the whole number with the largest unit of
/// its own kind that leaves nothing over.
pub fn canonical(text: &str) -> String {
    let end = text.find(|c: char| !c.is_ascii_digit() && c != '.');
    let (number, unit) = text.split_at(end.unwrap_or(text.len()));
    let (base, units): (u128, &[&str]) = match unit.ends_with('i') {
        true => (1024, &["", "Ki", "Mi", "Gi", "Ti"]),
        false => (1000, &["m", "", "k", "M", "G", "T"]),
    };
    let mut at = units.iter().position(|u| *u == unit).expect("a unit");
    let (whole, part) = number.split_once('.').unwrap_or((number, ""));
    let over = 10_u128.pow(part.len().try_into().unwrap());
    let mut amount: u128 = format!("{whole}{part}").parse().unwrap();
    while !amount.is_multiple_of(over) {
        amount *= base;
        at -= 1;
    }
    amount /= over;
    while amount.is_multiple_of(base) && at + 1 < units.len() {
        amount /= base;
        at += 1;
    }
    format!("{amount}{}", units[at])
}

/// Writes every amount of a pod as the API does.
fn amounts(pod: &mut Value) {
    let write = |amount: &mut Value| {
        if let Some(text) = amount.as_str() {
            *amount = json!(canonical(text));
        }
    };
    for list in ["initContainers", "containers"] {
        let containers = pod["spec"].get_mut(list).and_then(Value::as_array_mut);
        for container in containers.into_iter().flatten() {
            for kind in ["limits", "requests"] {
                let all = container.pointer_mut(&format!("/resources/{kind}"));
                let all = all.and_then(Value::as_object_mut);
                all.into_iter().flatten().for_each(|(_, a)| write(a));
            }
        }
    }
    let volumes = pod["spec"].get_mut("volumes").and_then(Value::as_array_mut);
    for volume in volumes.into_iter().flatten() {
        volume.pointer_mut("/emptyDir/sizeLimit").map(write);
    }
}

/// What the API adds to a pod by itself, and what it leaves out.
fn defaults(pod: &mut Value) {
    amounts(pod);
    let set = |object: &mut Value, name: &str, value: Value| {
        if object.get(name).is_none_or(Value::is_null) {
            object[name] = value;
        }
    };
    let spec = &mut pod["spec"];
    set(spec, "dnsPolicy", json!("ClusterFirst"));
    set(spec, "schedulerName", json!("default-scheduler"));
    set(spec, "priority", json!(0));
    set(
        spec,
        "tolerations",
        json!([{"key": "node.kubernetes.io/not-ready", "operator": "Exists",
            "effect": "NoExecute", "tolerationSeconds": 300}]),
    );
    if let Some(spec) = spec.as_object_mut() {
        // These are no pointers there, so a `false` is left out.
        for name in ["hostNetwork", "hostPID", "hostIPC"] {
            if spec.get(name) == Some(&json!(false)) {
                spec.remove(name);
            }
        }
    }
    for list in ["initContainers", "containers"] {
        let containers = spec.get_mut(list).and_then(Value::as_array_mut);
        for container in containers.into_iter().flatten() {
            set(
                container,
                "terminationMessagePath",
                json!("/dev/termination-log"),
            );
            set(container, "terminationMessagePolicy", json!("File"));
            for probe in ["startupProbe", "readinessProbe"] {
                if let Some(probe) = container.get_mut(probe) {
                    set(probe, "successThreshold", json!(1));
                }
            }
        }
    }
    pod["status"] = json!({"phase": "Pending", "qosClass": "Guaranteed"});
}

impl FakeApi {
    /// A cluster of a good version with nothing in it.
    pub fn new() -> Self {
        let api = Self(Arc::default());
        api.version("1", "33", "v1.33.13+k3s1");
        api
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A client whose requests come here.
    pub fn client(&self, namespace: &str) -> kube::Client {
        let api = self.clone();
        let service = tower::service_fn(move |request: http::Request<Body>| {
            let api = api.clone();
            async move { api.serve(request).await }
        });
        kube::Client::new(service, namespace)
    }

    async fn serve(
        &self,
        request: http::Request<Body>,
    ) -> Result<http::Response<Answer>, BoxError> {
        let (head, body) = request.into_parts();
        let body = body.collect_bytes().await?;
        let asked = Asked {
            method: head.method.to_string(),
            path: head.uri.path().to_owned(),
            query: head.uri.query().unwrap_or("").to_owned(),
            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        };
        let (fault, (mut code, value)) = {
            let mut state = self.state();
            state.asked.push(asked.clone());
            let fault = state.fault(&asked.method, &asked.path);
            let is_done = matches!(fault, None | Some(Fault::Lost | Fault::Cut));
            let answer = if is_done {
                state.answer(&asked)
            } else {
                (0, Value::Null)
            };
            (fault, answer)
        };
        let mut text = match value {
            Value::String(log) => log,
            other => other.to_string(),
        };
        let mut is_cut = false;
        match fault {
            None => {}
            Some(Fault::Refused(status, reason, message)) => {
                let (status, value) = failure(status, reason, message, "");
                (code, text) = (status, value.to_string());
            }
            Some(Fault::Proxy(status)) => {
                (code, text) = (status, "<html>no such page</html>".into());
            }
            Some(Fault::Unreachable | Fault::Lost) => {
                return Err("the connection was closed".into());
            }
            Some(Fault::Cut) => {
                text.truncate(text.len() / 2);
                is_cut = true;
            }
            Some(Fault::Silent) => std::future::pending().await,
        }
        let mut parts = VecDeque::from([Ok(Bytes::from(text))]);
        if is_cut {
            parts.push_back(Err("the connection was closed in the middle".into()));
        }
        let date = Moment::now() + SignedDuration::from_secs(self.state().clock);
        let date = DateTimePrinter::new().timestamp_to_rfc9110_string(&date)?;
        let answer = http::Response::builder().status(code).header("date", date);
        Ok(answer.body(Answer(parts))?)
    }

    /// The version that the cluster says.
    pub fn version(&self, major: &str, minor: &str, whole: &str) {
        self.state().version = json!({
            "major": major, "minor": minor, "gitVersion": whole, "gitCommit": "",
            "gitTreeState": "clean", "buildDate": "", "goVersion": "", "compiler": "",
            "platform": "linux/amd64",
        });
    }

    /// Sets its clock ahead of the own one.
    pub fn clock(&self, seconds: i64) {
        self.state().clock = seconds;
    }

    /// Says who the Studio is there.
    pub fn myself(&self, name: &str, groups: &[&str]) {
        self.state().myself = json!({"username": name, "groups": groups});
    }

    /// Puts an object there, as somebody else would.
    pub fn put(&self, resource: &str, mut object: Value) {
        let mut state = self.state();
        let id = state.next();
        let meta = object["metadata"].as_object_mut().unwrap();
        let mut set = |name: &str, value: Value| {
            meta.entry(name).or_insert(value);
        };
        set("uid", json!(format!("00000000-0000-4000-9000-{id:012x}")));
        set("resourceVersion", json!(id.to_string()));
        set("creationTimestamp", json!(now()));
        let part = |name: &str| text_at(&object, &format!("/metadata/{name}")).to_owned();
        let key = (resource.to_owned(), part("namespace"), part("name"));
        state.objects.insert(key, object);
    }

    fn key(state: &State, resource: &str, name: &str) -> Option<Key> {
        let mut keys = state.objects.keys();
        keys.find(|k| k.0 == resource && k.2 == name).cloned()
    }

    /// An object by its name, whatever its namespace.
    pub fn get(&self, resource: &str, name: &str) -> Option<Value> {
        let state = self.state();
        state
            .objects
            .get(&Self::key(&state, resource, name)?)
            .cloned()
    }

    /// Changes an object, as the kubelet or an operator would.
    pub fn edit(&self, resource: &str, name: &str, change: impl FnOnce(&mut Value)) {
        let mut state = self.state();
        let key = Self::key(&state, resource, name).expect("the object to change");
        change(state.objects.get_mut(&key).unwrap());
    }

    /// Takes an object away. It says whether there was one.
    pub fn remove(&self, resource: &str, name: &str) -> bool {
        let mut state = self.state();
        let key = Self::key(&state, resource, name);
        key.is_some_and(|key| state.objects.remove(&key).is_some())
    }

    /// The names of all objects of a kind.
    pub fn names(&self, resource: &str) -> Vec<String> {
        let state = self.state();
        let keys = state.objects.keys().filter(|k| k.0 == resource);
        keys.map(|k| k.2.clone()).collect()
    }

    /// The next `times` requests of the method whose path holds the text fail.
    pub fn fail(&self, method: &'static str, path: &str, fault: Fault, times: usize) {
        self.fail_after(0, method, path, fault, times);
    }

    /// The same after some that go well.
    pub fn fail_after(
        &self,
        after: usize,
        method: &'static str,
        path: &str,
        fault: Fault,
        times: usize,
    ) {
        self.state().rules.push(Rule {
            method,
            path: path.to_owned(),
            fault,
            after,
            times,
        });
    }

    /// All is well again.
    pub fn mend(&self) {
        self.state().rules.clear();
    }

    /// What the admission does to every new object. A text at `refused`
    /// denies it.
    pub fn admission(&self, change: impl Fn(&mut Value) + Send + Sync + 'static) {
        self.state().admission = Some(Arc::new(change));
    }

    /// What becomes of a pod as soon as it is made.
    pub fn kubelet(&self, change: impl Fn(&mut Value) + Send + Sync + 'static) {
        self.state().kubelet = Some(Arc::new(change));
    }

    /// Whether a deleted pod stays until [`FakeApi::remove`].
    pub fn hold_pods(&self, holds: bool) {
        self.state().holds_pods = holds;
    }

    /// Gives a container a log. Each line has its time.
    pub fn log(&self, pod: &str, container: &str, lines: &[(&str, &str)]) {
        let lines = lines.iter().map(|(at, line)| format!("{at} {line}\n"));
        let key = (pod.to_owned(), container.to_owned());
        self.state().logs.insert(key, lines.collect());
    }

    /// Every request until now.
    pub fn asked(&self) -> Vec<Asked> {
        self.state().asked.clone()
    }

    /// The requests that change something, as `POST /path`.
    pub fn changes(&self) -> Vec<String> {
        let changes = |a: &Asked| a.method != "GET" && !a.query.contains("dryRun");
        let line = |a: Asked| format!("{} {}", a.method, a.path);
        self.asked().into_iter().filter(changes).map(line).collect()
    }
}

/// The status that a kubelet gives to a pod whose session runs.
pub fn running() -> Value {
    let at = now();
    let done = |name: &str| {
        json!({"name": name, "ready": true, "restartCount": 0, "image": "", "imageID": "",
            "state": {"terminated": {"exitCode": 0, "reason": "Completed", "finishedAt": at}}})
    };
    json!({
        "phase": "Running", "startTime": at,
        "conditions": [{"type": "PodScheduled", "status": "True"}],
        "initContainerStatuses": [done("install-agent"), done("init-pod")],
        "containerStatuses": [{"name": "session", "ready": true, "restartCount": 0,
            "image": "", "imageID": "", "state": {"running": {"startedAt": at}}}],
    })
}

/// The time of a text of the cluster, for the comparison in a test.
pub fn time(text: &str) -> Timestamp {
    Timestamp::parse(&text.replace('Z', ".000Z")).unwrap()
}

/// The pieces of an answer.
struct Answer(VecDeque<Result<Bytes, BoxError>>);

impl http_body::Body for Answer {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        let next = self.0.pop_front();
        Poll::Ready(next.map(|part| part.map(http_body::Frame::data)))
    }
}
