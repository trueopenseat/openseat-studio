//! The conformance suite on a real cluster. `tests/e2e/kubernetes-launcher.sh`
//! prepares it, on a cluster that is there for tests.
//!
//! The backend has the account of the server with its Role and no right more.
//! What only the operator or the kubelet can do goes through `kubectl` with
//! all rights. In the place of the agent stands `stand_in_pod.py`. The test
//! runs on the node, because it counts the processes there.
//!
//! In directory mode the namespace is that of `packaging/kubernetes/directory`
//! with its admission rule, and the homes of two people are on one NFS export.

use openseat_studio_launch::conformance::{self, Subject, Verdict};
use openseat_studio_launch::kubernetes::{
    KubernetesLauncher, NoEvidence, Settings, StoredEvidence,
};
use openseat_studio_launch::{
    BoxFuture, DynLauncher, LogQuery, LogStream, ObjectRef, ObjectStatus, Protection,
};
use openseat_studio_types::catalogue::ResourceProfile;
use openseat_studio_types::config::{Backend, Config};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::id::{InstallationId, UserId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::kubernetes::evidence::{
    Attempt, CanaryLine, Family, NetworkEvidence, Reached, Target, TestResult,
};
use openseat_studio_types::kubernetes::homes::KeptHome;
use openseat_studio_types::kubernetes::identity::{IdentityMode, mapping_entry};
use openseat_studio_types::kubernetes::names::{
    APPARMOR_LOADED, CONTROL_ACCOUNT, LABEL_OWNER, OWNER_MAPPING, POD_SECURITY_LABELS,
    POLICY_AGENT, POLICY_DENY, POLICY_DNS, READBACK_ROLE, SESSION_ACCOUNT, apparmor_label,
    bootstrap_secret, home_claim,
};
use openseat_studio_types::kubernetes::network::METADATA_PROBES;
use openseat_studio_types::kubernetes::pod::{BOOTSTRAP_MOUNT, HOME_MOUNT, home};
use openseat_studio_types::kubernetes::role::role;
use openseat_studio_types::names::{BOOTSTRAP_FILE, LABEL_MANAGED_BY, PRODUCT, PRODUCT_SOCKET};
use openseat_studio_types::time::{Clock, SystemClock, Timestamp};
use openseat_studio_types::units::{Cpu, Size};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};

fn variable(name: &str) -> String {
    let name = format!("OPENSEAT_STUDIO_TEST_{name}");
    std::env::var(&name).unwrap_or_else(|_| panic!("{name} is not set"))
}

/// Which of the two modes the run is for.
fn mode() -> IdentityMode {
    let word = std::env::var("OPENSEAT_STUDIO_TEST_MODE");
    IdentityMode::from_word(word.as_deref().unwrap_or("allocated")).expect("a mode")
}

fn is_shared() -> bool {
    mode() == IdentityMode::Directory
}

/// The claim with the homes of all, in directory mode.
const HOMES: &str = "homes";

fn failed(why: impl Into<String>) -> Error {
    Error::new(ErrorCode::InternalUnexpected, why.into())
}

fn text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

/// `kubectl` in the namespace, with all rights.
fn kubectl(arguments: &[&str], input: &str) -> Output {
    let mut child = Command::new("kubectl")
        .args(["-n", &variable("NAMESPACE")])
        .args(arguments)
        .env("KUBECONFIG", variable("KUBECONFIG"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("kubectl runs");
    let mut stdin = child.stdin.take().unwrap();
    let _ = stdin.write_all(input.as_bytes());
    drop(stdin);
    child.wait_with_output().unwrap()
}

fn ask(arguments: &[&str], input: &str) -> Result<String> {
    let done = kubectl(arguments, input);
    if done.status.success() {
        return Ok(text(&done));
    }
    let said = String::from_utf8_lossy(&done.stderr);
    Err(failed(format!("kubectl {arguments:?}: {said}")))
}

fn apply(objects: &[Value]) {
    let list = json!({"apiVersion": "v1", "kind": "List", "items": objects});
    ask(&["apply", "-f", "-"], &list.to_string()).unwrap();
}

/// The manifests of directory mode for this namespace, and the homes. The
/// server has its account beside the sessions here. The policy and the
/// ClusterRole have one name in the whole cluster, and another installation
/// may use them: they are applied as they are and never changed.
fn install_directory() {
    let namespace = variable("NAMESPACE");
    let place = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packaging/kubernetes");
    let bound = format!("kind: ClusterRoleBinding\nmetadata:\n  name: {READBACK_ROLE}\n");
    for file in [
        "namespace",
        "role",
        "binding",
        "network",
        "admission",
        "mapping",
        "readback",
    ] {
        let path = place.join(format!("directory/{file}.yaml"));
        let text = std::fs::read_to_string(path).unwrap();
        let text = text
            .replace("openseat-studio-campus", &namespace)
            .replace(
                &bound,
                &bound.replace(READBACK_ROLE, &format!("{namespace}-readback")),
            )
            .replace(
                "    namespace: openseat-studio\n",
                &format!("    namespace: {namespace}\n"),
            );
        ask(&["apply", "-f", "-"], &text).unwrap();
    }
    let size = json!({"storage": "1Gi"});
    let volume = format!("homes-{namespace}");
    apply(&[
        json!({"apiVersion": "v1", "kind": "ServiceAccount", "automountServiceAccountToken": false,
            "metadata": {"name": CONTROL_ACCOUNT, "namespace": namespace}}),
        json!({"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": volume},
            "spec": {"capacity": size, "accessModes": ["ReadWriteMany"], "storageClassName": "",
                "persistentVolumeReclaimPolicy": "Retain", "mountOptions": ["nfsvers=4.2"],
                "claimRef": {"namespace": namespace, "name": HOMES},
                "nfs": {"server": variable("HOMES_SERVER"), "path": variable("HOMES_PATH")}}}),
        json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": HOMES, "namespace": namespace},
            "spec": {"accessModes": ["ReadWriteMany"], "storageClassName": "",
                "volumeName": volume, "resources": {"requests": size}}}),
    ]);
}

/// The record of a good network test. The suite asks nothing of the network:
/// what the rules hold off is tried by `tests/e2e/kubernetes.sh`.
struct Shown(Mutex<Option<NetworkEvidence>>);

impl StoredEvidence for Shown {
    fn newest<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Option<NetworkEvidence>>> {
        done(Ok(self.0.lock().unwrap().clone()))
    }

    fn home<'a>(&'a self, _: &'a str, _: UserId) -> BoxFuture<'a, Result<Option<KeptHome>>> {
        Box::pin(async { Ok(None) })
    }

    fn keep_home<'a>(&'a self, _: &'a str, _: UserId, _: KeptHome) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

impl Shown {
    async fn fill(&self, launcher: &KubernetesLauncher) {
        let result = good_result(launcher.config().storage_servers());
        let limit = Instant::now() + Duration::from_secs(30);
        let facts = launcher.network_facts(limit).await.unwrap();
        *self.0.lock().unwrap() = Some(NetworkEvidence {
            at: SystemClock.now(),
            result,
            cluster_id: facts.cluster_id.unwrap(),
            cluster_version: facts.cluster_version,
            cni: "none/0".into(),
            policy_digest: facts.policy_digest,
        });
    }
}

/// What the two pods of the network test write where everything is as it has
/// to be.
fn good_result(servers: &[IpAddr]) -> TestResult {
    let attempt = |target: Target, address: IpAddr| Attempt {
        target,
        family: Family::V4,
        address: Some(address),
        reached: if target.is_control() {
            Reached::Yes
        } else {
            Reached::No
        },
    };
    let fixed = |target| attempt(target, IpAddr::from([192, 0, 2, 1]));
    let metadata = METADATA_PROBES.into_iter().filter(IpAddr::is_ipv4);
    let line = CanaryLine {
        families: vec![Family::V4],
        attempts: [
            Target::Session,
            Target::KubernetesApi,
            Target::Dns,
            Target::AgentUrl,
            Target::OwnListener,
        ]
        .map(fixed)
        .into_iter()
        .chain(metadata.map(|a| attempt(Target::Metadata, a)))
        .chain(servers.iter().map(|a| attempt(Target::StorageServer, *a)))
        .collect(),
    };
    let result = TestResult::parse(&serde_json::to_string(&line).unwrap(), servers).unwrap();
    assert_eq!(result.failure(), None);
    result
}

/// It needs no cluster, so it says early that the record below is a good one.
#[test]
fn the_good_result_is_one_for_the_studio() {
    good_result(&[IpAddr::from([10, 0, 2, 15])]);
}

/// The namespace, the account and the policies, as the manifests have them.
fn install() {
    if is_shared() {
        return install_directory();
    }
    let namespace = variable("NAMESPACE");
    let meta = |name: &str| json!({"name": name, "namespace": namespace});
    let levels = POD_SECURITY_LABELS.map(|l| (l.to_owned(), json!("restricted")));
    let labels: serde_json::Map<_, _> = levels.into_iter().collect();
    let rules: Vec<Value> = role(IdentityMode::Allocated)
        .into_iter()
        .map(|r| json!({"apiGroups": [r.group], "resources": [r.resource], "verbs": r.verbs}))
        .collect();
    let account = |name: &str| {
        json!({"apiVersion": "v1", "kind": "ServiceAccount",
        "metadata": meta(name), "automountServiceAccountToken": false})
    };
    let of_role = "rbac.authorization.k8s.io";
    let policy = |name: &str, spec: Value| {
        let mut spec = spec;
        spec["podSelector"] = json!({"matchLabels": {LABEL_MANAGED_BY: PRODUCT}});
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": meta(name), "spec": spec})
    };
    let way = |label: &str, value: &str, ports: Value| {
        json!({"policyTypes": ["Egress"], "egress": [{"ports": ports, "to": [{
            "namespaceSelector": {}, "podSelector": {"matchLabels": {label: value}}}]}]})
    };
    let dns = json!([{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]);
    apply(&[
        json!({"apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": namespace, "labels": labels}}),
        account(CONTROL_ACCOUNT),
        account(SESSION_ACCOUNT),
        json!({"apiVersion": format!("{of_role}/v1"), "kind": "Role",
            "metadata": meta(CONTROL_ACCOUNT), "rules": rules}),
        json!({"apiVersion": format!("{of_role}/v1"), "kind": "RoleBinding",
            "metadata": meta(CONTROL_ACCOUNT),
            "roleRef": {"apiGroup": of_role, "kind": "Role", "name": CONTROL_ACCOUNT},
            "subjects": [{"kind": "ServiceAccount", "name": CONTROL_ACCOUNT,
                "namespace": namespace}]}),
        policy(POLICY_DENY, json!({"policyTypes": ["Ingress", "Egress"]})),
        policy(POLICY_DNS, way("k8s-app", "kube-dns", dns)),
        policy(
            POLICY_AGENT,
            way(
                "app.kubernetes.io/name",
                PRODUCT,
                json!([{"protocol": "TCP", "port": 8490}]),
            ),
        ),
    ]);
}

/// The way of the backend to the API. A test can cut it.
struct Wire {
    port: u16,
    is_cut: Arc<AtomicBool>,
}

impl Wire {
    async fn to(server: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let is_cut = Arc::new(AtomicBool::new(false));
        let cut = is_cut.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut near, _)) = listener.accept().await else {
                    continue;
                };
                let (server, cut) = (server.clone(), cut.clone());
                tokio::spawn(async move {
                    if cut.load(Ordering::SeqCst) {
                        return;
                    }
                    let Ok(mut far) = TcpStream::connect(&server).await else {
                        return;
                    };
                    let is_cut = async {
                        while !cut.load(Ordering::SeqCst) {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                        () = is_cut => {}
                    }
                });
            }
        });
        Self { port, is_cut }
    }
}

struct Real {
    backend: Backend,
    config: Config,
    wire: Wire,
    owners: Mutex<[UserId; 2]>,
    /// The last thing that a pod of the subject was named.
    count: Mutex<u32>,
    kubeconfig: PathBuf,
    evidence: Arc<Shown>,
}

impl Real {
    async fn new() -> Self {
        install();
        let view = ["config", "view", "--raw", "--minify", "-o", "json"];
        let admin: Value = serde_json::from_str(&ask(&view, "").unwrap()).unwrap();
        let cluster = &admin["clusters"][0]["cluster"];
        let server = cluster["server"].as_str().unwrap();
        let wire = Wire::to(server.trim_start_matches("https://").to_owned()).await;
        let token = ask(&["create", "token", CONTROL_ACCOUNT, "--duration=2h"], "").unwrap();
        let kubeconfig = std::env::temp_dir().join(format!("studio-kube-{}", wire.port));
        let of_server = json!({
            "apiVersion": "v1", "kind": "Config", "current-context": "studio",
            "clusters": [{"name": "studio", "cluster": {
                "server": format!("https://127.0.0.1:{}", wire.port),
                "certificate-authority-data": cluster["certificate-authority-data"]}}],
            "users": [{"name": "studio", "user": {"token": token}}],
            "contexts": [{"name": "studio", "context": {"cluster": "studio", "user": "studio"}}],
        });
        let mut file = std::fs::OpenOptions::new();
        let file = file
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&kubeconfig);
        file.unwrap()
            .write_all(of_server.to_string().as_bytes())
            .unwrap();
        let of_mode = if is_shared() {
            format!(
                "identity_mode = \"directory\"\nshared_home_claim = \"{HOMES}\"\n\
                 shared_home_servers = [\"{}\"]",
                variable("HOMES_SERVER")
            )
        } else {
            format!(
                "storage_class = \"{}\"\nallow_insecure_unverified_network_policy = true",
                variable("CLASS")
            )
        };
        let config = format!(
            r#"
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
session_namespace = "{}"
agent_image = "{}"
kubeconfig_file = "{}"
{of_mode}
"#,
            variable("NAMESPACE"),
            variable("IMAGE"),
            kubeconfig.display()
        );
        let config = Config::parse(&config).unwrap();
        let real = Self {
            backend: config.backends[0].clone(),
            config,
            wire,
            owners: Mutex::new([UserId::new(), UserId::new()]),
            count: Mutex::new(0),
            kubeconfig,
            evidence: Arc::new(Shown(Mutex::new(None))),
        };
        if is_shared() {
            let launcher = real.backend_of(InstallationId::new());
            real.evidence.fill(&launcher).await;
            // The dry runs need somebody in the mapping, before the first case.
            let [ada, _] = real.accounts();
            real.enter(UserId::new(), &ada).unwrap();
        }
        real
    }

    fn backend_of(&self, installation: InstallationId) -> KubernetesLauncher {
        KubernetesLauncher::new(Settings {
            backend: self.backend.clone(),
            kubernetes: self.backend.kubernetes.clone().unwrap(),
            installation,
            evidence: if is_shared() {
                self.evidence.clone()
            } else {
                Arc::new(NoEvidence)
            },
            clock: Arc::new(SystemClock),
            endpoint: self.config.agent.endpoint.clone(),
            allocated_uid_max: self.config.identity.allocated_uid_max,
        })
    }

    fn owner(&self, account: &PosixIdentity) -> UserId {
        let [a, b] = *self.owners.lock().unwrap();
        if account.name == "ada" { a } else { b }
    }

    fn claim(&self, account: &PosixIdentity) -> String {
        if is_shared() {
            return HOMES.into();
        }
        home_claim(self.owner(account))
    }

    /// Enters a user in the owner mapping and waits until the rule goes by it.
    fn enter(&self, owner: UserId, account: &PosixIdentity) -> Result<()> {
        if !is_shared() {
            return Ok(());
        }
        let entry = mapping_entry(account.uid, account.gid, None, &account.groups);
        let patch = json!({"data": {owner.to_string(): entry}}).to_string();
        ask(
            &[
                "patch",
                "configmap",
                OWNER_MAPPING,
                "--type=merge",
                "-p",
                &patch,
            ],
            "",
        )?;
        let pod = Self::helper("mapped", owner, account, HOMES, "true", "").to_string();
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            match ask(&["create", "--dry-run=server", "-f", "-"], &pod) {
                Ok(_) => return Ok(()),
                Err(error) if Instant::now() > end => return Err(error),
                Err(_) => std::thread::sleep(Duration::from_millis(300)),
            }
        }
    }

    fn name(&self, what: &str) -> String {
        let mut count = self.count.lock().unwrap();
        *count += 1;
        format!("{what}-{}-{count}", std::process::id())
    }

    /// A pod that runs a script as an account with its claim. In directory
    /// mode it is one that the admission rule lets in.
    fn helper(
        name: &str,
        owner: UserId,
        account: &PosixIdentity,
        claim: &str,
        script: &str,
        file: &str,
    ) -> Value {
        let mut ids = json!({"runAsNonRoot": true, "runAsUser": account.uid,
            "runAsGroup": account.gid, "seccompProfile": {"type": "RuntimeDefault"}});
        let mut metadata = json!({"name": name});
        if is_shared() {
            ids["supplementalGroupsPolicy"] = "Strict".into();
            metadata["labels"] = json!({LABEL_MANAGED_BY: PRODUCT, LABEL_OWNER: owner.to_string()});
        } else {
            ids["fsGroup"] = account.gid.into();
            ids["fsGroupChangePolicy"] = "OnRootMismatch".into();
        }
        json!({"apiVersion": "v1", "kind": "Pod", "metadata": metadata, "spec": {
            "restartPolicy": "Never", "automountServiceAccountToken": false,
            "serviceAccountName": SESSION_ACCOUNT, "terminationGracePeriodSeconds": 1,
            "securityContext": ids,
            "containers": [{"name": "main", "image": variable("IMAGE"),
                "command": ["sh", "-c", script, "sh", file],
                "securityContext": {"allowPrivilegeEscalation": false,
                    "runAsUser": account.uid, "runAsGroup": account.gid,
                    "capabilities": {"drop": ["ALL"]}},
                "volumeMounts": [{"name": "home", "mountPath": HOME_MOUNT}]}],
            "volumes": [{"name": "home", "persistentVolumeClaim": {"claimName": claim}}],
        }})
    }

    /// Runs a script as an account with its claim, in a pod of its own.
    fn on_claim(&self, account: &PosixIdentity, script: &str, file: &str) -> Result<String> {
        let name = self.name("helper");
        let claim = self.claim(account);
        let pod = Self::helper(&name, self.owner(account), account, &claim, script, file);
        ask(&["create", "-f", "-"], &pod.to_string())?;
        let pod = format!("pod/{name}");
        let phase = "-o=jsonpath={.status.phase}";
        let end = Instant::now() + Duration::from_secs(60);
        let phase = loop {
            let phase = ask(&["get", &pod, phase], "")?;
            if ["Succeeded", "Failed"].contains(&phase.as_str()) || Instant::now() > end {
                break phase;
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        let said = ask(&["logs", &pod], "");
        // A claim cannot go while a pod names it.
        ask(&["delete", &pod, "--wait=true"], "")?;
        if phase != "Succeeded" {
            return Err(failed(format!("a helper pod is {phase}: {said:?}")));
        }
        said
    }

    /// Lets the stand-in do something and waits until it has.
    fn tell(pod: &str, what: &str, is_answered: bool) -> Result<String> {
        let script = "cd \"$OPENSEAT_STUDIO_RUNTIME_DIR\" && rm -f did && echo \"$1\" > do.new &&
             mv do.new do
             [ \"$2\" = true ] || exit 0
             for i in $(seq 300); do [ -e did ] && exec cat did; sleep 0.1; done; exit 1";
        exec(pod, script, &[what, &is_answered.to_string()])
    }

    fn attempted(&self, protection: Protection, session: &ObjectRef, other: &str) -> Result<bool> {
        let pod = session.name.as_str();
        let [a, _] = self.accounts();
        // An attempt that nobody could make shows nothing.
        let denied = |script: &str, arguments: &[&str]| {
            exec(pod, script, arguments)?;
            exec(other, "true", &[])?;
            Ok::<_, Error>(exec(other, script, arguments).is_err())
        };
        match protection {
            Protection::CredentialPrivacy => {
                let file = format!("{BOOTSTRAP_MOUNT}/{BOOTSTRAP_FILE}");
                let own = exec(pod, "cat \"$1\"", &[&file])?;
                let theirs = exec(other, "cat \"$1\"", &[&file])?;
                let of_kubernetes = "[ -e /var/run/secrets/kubernetes.io ]";
                let namespace = variable("NAMESPACE");
                let account = format!("--as=system:serviceaccount:{namespace}:{SESSION_ACCOUNT}");
                let can = kubectl(&["auth", "can-i", "get", "secrets", &account], "");
                Ok(own != theirs && exec(pod, of_kubernetes, &[]).is_err() && text(&can) == "no")
            }
            Protection::DistinctIdentity => {
                let status = exec(pod, "cat /proc/1/status", &[])?;
                let of = |key: &str| -> Vec<u32> {
                    let line = status.lines().find_map(|l| l.strip_prefix(key));
                    let numbers = line.unwrap_or_default().split_whitespace();
                    numbers.filter_map(|n| n.parse().ok()).collect()
                };
                let theirs = exec(other, "id -u", &[])?;
                Ok(of("Uid:") == [a.uid; 4]
                    && of("Gid:") == [a.gid; 4]
                    && of("Groups:").iter().all(|g| *g == a.gid)
                    && theirs != a.uid.to_string())
            }
            Protection::FsIsolation => {
                let file = a.home.join("conformance-private").display().to_string();
                exec(pod, "echo private > \"$1\"", &[&file])?;
                let writes = "touch /etc/x || touch /usr/x || touch /x";
                Ok(denied("cat \"$1\"", &[&file])? && exec(pod, writes, &[]).is_err())
            }
            Protection::PeerIsolation => {
                exec(pod, "sleep 987654 > /dev/null 2>&1 &", &[])?;
                // The brackets keep the script from finding itself.
                denied("grep -aqs '98765[4]' /proc/[1-9]*/cmdline", &[])
            }
            Protection::PrivateListener => {
                let address = ["get", "pod", pod, "-o=jsonpath={.status.podIP}"];
                let address = ask(&address, "")?;
                let runtime = exec(pod, "echo \"$OPENSEAT_STUDIO_RUNTIME_DIR\"", &[])?;
                let socket = format!("{runtime}/{PRODUCT_SOCKET}");
                let connect = "python3 -I -c 'import socket, sys
s = socket.create_connection((sys.argv[1], 9999), 3)' \"$1\"";
                Ok(denied("[ -S \"$1\" ]", &[&socket])? && denied(connect, &[&address])?)
            }
            Protection::ResourceLimits => self.is_limited(pod),
            Protection::SurvivesStudioRestart => {
                // The Studio is a client of the API and nothing more. What
                // could end the pod with it is an owner.
                let owner = "-o=jsonpath={.metadata.ownerReferences}{.metadata.uid}";
                Ok(ask(&["get", "pod", pod, owner], "")? == session.nonce)
            }
            _ => Err(failed("no attempt is known")),
        }
    }

    /// A pod that is the same but for its name takes twice the memory. It is
    /// another one because the end is that of the whole container.
    fn is_limited(&self, pod: &str) -> Result<bool> {
        let whole = ask(&["get", "pod", pod, "-o", "json"], "")?;
        let whole: Value = serde_json::from_str(&whole).map_err(|e| failed(e.to_string()))?;
        let mut spec = whole["spec"].clone();
        spec.as_object_mut().unwrap().remove("nodeName");
        let name = self.name("limits");
        let mut metadata = json!({"name": name});
        if is_shared() {
            // The rule wants the labels, and the Secret of this very pod.
            metadata["labels"] = whole["metadata"]["labels"].clone();
            let secret = ask(
                &["get", "secret", &format!("{pod}-bootstrap"), "-o", "json"],
                "",
            )?;
            let secret: Value = serde_json::from_str(&secret).map_err(|e| failed(e.to_string()))?;
            let own = bootstrap_secret(&name);
            apply(&[
                json!({"apiVersion": "v1", "kind": "Secret", "data": secret["data"],
                "metadata": {"name": own, "namespace": variable("NAMESPACE")}}),
            ]);
            for volume in spec["volumes"].as_array_mut().into_iter().flatten() {
                if volume.get("secret").is_some() {
                    volume["secret"]["secretName"] = own.as_str().into();
                }
            }
        }
        let copy = json!({"apiVersion": "v1", "kind": "Pod", "metadata": metadata,
            "spec": spec});
        ask(&["create", "-f", "-"], &copy.to_string())?;
        let named = format!("pod/{name}");
        let limit = exec(pod, "cat /sys/fs/cgroup/memory.max", &[])?;
        let limited = async_free(|| {
            ask(
                &["wait", &named, "--for=condition=Ready", "--timeout=60s"],
                "",
            )?;
            let Ok(limit) = limit.parse::<u64>() else {
                return Ok(false);
            };
            Self::tell(&name, &format!("fill {}", limit * 2), false)?;
            let reason = "-o=jsonpath={.status.containerStatuses[0].state.terminated.reason}";
            let end = Instant::now() + Duration::from_secs(60);
            while Instant::now() < end {
                match ask(&["get", &named, reason], "")?.as_str() {
                    "" => std::thread::sleep(Duration::from_millis(200)),
                    reason => return Ok(reason == "OOMKilled"),
                }
            }
            Ok(false)
        });
        ask(&["delete", &named, "--wait=true"], "")?;
        limited
    }
}

impl Drop for Real {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.kubeconfig);
    }
}

fn async_free<T>(work: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(work)
}

/// Runs a script in the session container of a pod.
fn exec(pod: &str, script: &str, arguments: &[&str]) -> Result<String> {
    let fixed = ["exec", pod, "-c", "session", "--", "sh", "-c", script, "sh"];
    ask(&[&fixed[..], arguments].concat(), "")
}

fn done<T: Send + 'static>(value: Result<T>) -> BoxFuture<'static, Result<T>> {
    Box::pin(async move { value })
}

impl Subject for Real {
    fn launcher(&self, installation: InstallationId) -> Arc<dyn DynLauncher> {
        let launcher = self.backend_of(installation);
        // The server does this when it becomes the active one. No launch
        // passes before it, and in allocated mode it is nothing.
        let limit = Instant::now() + Duration::from_secs(150);
        let tried = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(launcher.probe_admission(limit))
        });
        tried.expect("an answer of the cluster to the dry runs");
        Arc::new(launcher)
    }

    fn backend(&self) -> Backend {
        self.backend.clone()
    }

    fn base(&self) -> String {
        variable("IMAGE")
    }

    /// The homes of directory mode belong to the operator.
    fn cannot_run(&self) -> Vec<(&'static str, String)> {
        let why = "no launcher removes a home from the storage of the operator";
        is_shared()
            .then(|| ("L22", why.into()))
            .into_iter()
            .collect()
    }

    fn accounts(&self) -> [PosixIdentity; 2] {
        // The export has the homes of these two.
        let first = if is_shared() {
            70000
        } else {
            self.config.identity.allocated_uid_min
        };
        [("ada", first + 1), ("bob", first + 2)].map(|(name, id)| PosixIdentity {
            uid: id,
            gid: id,
            groups: Vec::new(),
            name: name.into(),
            home: home(mode(), name),
            shell: "/bin/sh".into(),
        })
    }

    fn owners(&self) -> [UserId; 2] {
        let next = [UserId::new(), UserId::new()];
        *self.owners.lock().unwrap() = next;
        for (owner, account) in next.into_iter().zip(self.accounts()) {
            self.enter(owner, &account)
                .expect("an entry in the mapping");
        }
        next
    }

    fn profile(&self) -> ResourceProfile {
        ResourceProfile {
            name: "test".into(),
            cpu: Cpu::parse("0.2"),
            memory: Some(Size::mib(64)),
            processes: Some(64),
        }
    }

    fn now(&self) -> Timestamp {
        SystemClock.now()
    }

    fn break_listing(&self, broken: bool) -> BoxFuture<'_, Result<()>> {
        self.wire.is_cut.store(broken, Ordering::SeqCst);
        Box::pin(async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok(())
        })
    }

    fn fork<'a>(&'a self, object: &'a ObjectRef) -> BoxFuture<'a, Result<()>> {
        done(Self::tell(object.name.as_str(), "fork", true).map(drop))
    }

    fn processes<'a>(&'a self, object: &'a ObjectRef) -> BoxFuture<'a, Result<usize>> {
        // By what each process says of itself, whatever became of the pod.
        let uid = object.nonce.replace('-', "_");
        let entries = std::fs::read_dir("/proc").into_iter().flatten().flatten();
        let inside = entries.filter(|e| {
            let group = std::fs::read_to_string(e.path().join("cgroup"));
            group.is_ok_and(|g| g.contains(&uid) || g.contains(&object.nonce))
        });
        done(Ok(inside.count()))
    }

    fn exit<'a>(&'a self, object: &'a ObjectRef, code: i32) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            // It may have been started this moment.
            let named = format!("pod/{}", object.name);
            let ready = "--for=condition=Ready";
            ask(&["wait", &named, ready, "--timeout=60s"], "")?;
            Self::tell(object.name.as_str(), &format!("exit {code}"), false).map(drop)
        })
    }

    /// What the Secret has, as soon as the pod has it too. Without a Secret
    /// it is what the pod still has.
    fn placed_token<'a>(&'a self, name: &'a ObjectName) -> BoxFuture<'a, Result<Option<String>>> {
        Box::pin(async move {
            let token = |file: &str| {
                let file: Option<Value> = serde_json::from_str(file).ok();
                file.and_then(|f| Some(f["launch_token"].as_str()?.to_owned()))
            };
            let secret = bootstrap_secret(name);
            let key = BOOTSTRAP_FILE.replace('.', "\\.");
            let wanted =
                format!("-o=go-template={{{{index .data \"{BOOTSTRAP_FILE}\" | base64decode}}}}");
            let placed = kubectl(&["get", "secret", &secret, &wanted], "");
            let placed = placed.status.success().then(|| token(&text(&placed)));
            assert!(placed != Some(None), "the Secret has no {key}");
            let file = format!("{BOOTSTRAP_MOUNT}/{BOOTSTRAP_FILE}");
            let mounted = || exec(name.as_str(), "cat \"$1\"", &[&file]).ok();
            let Some(placed) = placed.flatten() else {
                return Ok(mounted().and_then(|file| token(&file)));
            };
            let end = Instant::now() + Duration::from_secs(150);
            while Instant::now() < end {
                if mounted().and_then(|file| token(&file)).as_ref() == Some(&placed) {
                    return Ok(Some(placed));
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(failed("the pod did not get the new token"))
        })
    }

    fn write_home<'a>(
        &'a self,
        account: &'a PosixIdentity,
        file: &'a str,
    ) -> BoxFuture<'a, Result<()>> {
        let script = format!(
            "umask 077; mkdir -p {0} && echo mine > \"{0}/$1\"",
            account.home.display()
        );
        done(self.on_claim(account, &script, file).map(drop))
    }

    fn home_has<'a>(
        &'a self,
        account: &'a PosixIdentity,
        file: &'a str,
    ) -> BoxFuture<'a, Result<Option<bool>>> {
        let claim = format!("--field-selector=metadata.name={}", self.claim(account));
        let found = ask(&["get", "persistentvolumeclaims", "-o=name", &claim], "");
        done(found.and_then(|found| {
            if found.is_empty() {
                return Ok(None);
            }
            let script = format!(
                "if [ -e \"{}/$1\" ]; then echo true; else echo false; fi",
                account.home.display()
            );
            let said = self.on_claim(account, &script, file)?;
            Ok(said.parse().ok())
        }))
    }

    fn attempt<'a>(
        &'a self,
        protection: Protection,
        session: &'a ObjectRef,
    ) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            // B has a session of another installation, beside that of A.
            let installation = InstallationId::new();
            let launcher = self.launcher(installation);
            let [_, b] = self.accounts();
            let mut request = conformance::request(self, installation)?;
            request.identity = b.clone();
            request.owner = UserId::new();
            self.enter(request.owner, &b)?;
            let limit = || Instant::now() + Duration::from_secs(60);
            let home = request.home;
            launcher
                .prepare_home(request.owner, b, home, limit())
                .await?;
            let material = conformance::material(&request)?;
            let owner = request.owner;
            let other = launcher.start(request, material, limit()).await?;
            let named = format!("pod/{}", other.name);
            let ready = ["wait", &named, "--for=condition=Ready", "--timeout=60s"];
            let held = ask(&ready, "")
                .and_then(|_| self.attempted(protection, session, other.name.as_str()));
            launcher.delete(other, limit()).await?;
            if !is_shared() {
                ask(&["delete", "persistentvolumeclaim", &home_claim(owner)], "")?;
            }
            held
        })
    }
}

/// AT-LNCH-01-1 and LCON-06 over the backend of a cluster.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a cluster: tests/e2e/kubernetes-launcher.sh"]
async fn at_lnch_01_1_the_suite_on_a_real_cluster() {
    let real = Real::new().await;
    let only = std::env::var("OPENSEAT_STUDIO_TEST_CASES").unwrap_or_default();
    let cases: Vec<&str> = match only.as_str() {
        "" => conformance::CASES.iter().map(|(case, _)| *case).collect(),
        some => some.split_whitespace().collect(),
    };
    let mut failures = HashMap::new();
    for case in cases {
        let began = Instant::now();
        let verdict = conformance::run(&real, case).await;
        println!("{case}: {verdict:?} in {:.1?}", began.elapsed());
        if matches!(verdict, Verdict::Failed(_)) {
            failures.insert(case.to_owned(), verdict);
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A pod that the node can never run says why, long before the limit of the
/// start.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a cluster: tests/e2e/kubernetes-launcher.sh"]
async fn a_pod_without_its_apparmor_profile_ends_and_says_so() {
    let mut real = Real::new().await;
    let keys = real.backend.kubernetes.as_mut().unwrap();
    keys.apparmor_profile = Some("nobody-loaded-this".into());
    // The nodes say that they have it, and do not.
    let label = apparmor_label("nobody-loaded-this");
    let set = |label: &str| ask(&["label", "nodes", "--all", "--overwrite", label], "").unwrap();
    set(&format!("{label}={APPARMOR_LOADED}"));
    let said = last_word(&real, |_| {}).await;
    set(&format!("{label}-"));
    assert!(said.starts_with("launcher.start_failed: "), "{said}");
    assert!(said.contains("backends[].apparmor_profile"), "{said}");
}

/// A pod that no node has room for says so while it waits.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a cluster: tests/e2e/kubernetes-launcher.sh"]
async fn a_pod_without_a_node_says_what_is_missing() {
    let real = Real::new().await;
    let said = last_word(&real, |profile| profile.cpu = Cpu::parse("500")).await;
    assert!(said.contains("Insufficient cpu"), "{said}");
}

/// Starts a session and waits until the backend has a word of its own.
async fn last_word(real: &Real, edit: impl FnOnce(&mut ResourceProfile)) -> String {
    let installation = InstallationId::new();
    let launcher = real.launcher(installation);
    let mut request = conformance::request(real, installation).unwrap();
    edit(&mut request.profile);
    let limit = || Instant::now() + Duration::from_secs(60);
    let owner = request.owner;
    let (identity, home) = (request.identity.clone(), request.home);
    let ready = launcher.prepare_home(owner, identity, home, limit()).await;
    ready.unwrap();
    let material = conformance::material(&request).unwrap();
    let is_too_big = request.profile.cpu > Cpu::parse("100");
    let object = launcher.start(request, material, limit()).await.unwrap();
    let end = limit();
    let said = loop {
        assert!(Instant::now() < end, "nothing was said");
        tokio::time::sleep(Duration::from_millis(500)).await;
        let status = launcher.status(object.clone()).await.unwrap();
        let mut logs = launcher
            .logs(object.clone(), LogQuery::default())
            .await
            .unwrap();
        let mut last = None;
        while let Some(chunk) = logs.next().await {
            last = Some(chunk.unwrap()).filter(|c| c.stream == LogStream::System);
        }
        let has_ended = matches!(status, ObjectStatus::Exited { .. });
        if let Some(last) = last.filter(|_| has_ended || is_too_big) {
            break String::from_utf8(last.bytes).unwrap();
        }
    };
    println!("{said}");
    launcher.delete(object, limit()).await.unwrap();
    ask(&["delete", "persistentvolumeclaim", &home_claim(owner)], "").unwrap();
    said
}
