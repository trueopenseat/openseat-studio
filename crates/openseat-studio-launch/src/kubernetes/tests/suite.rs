//! The conformance suite over the cluster in memory. What only a kernel can
//! show, the same suite shows on a real cluster: `tests/kubernetes_cluster.rs`.

use super::super::fake_api::Fault;
use super::*;
use crate::conformance::{self, Subject, Verdict};
use openseat_studio_types::kubernetes::names::{bootstrap_secret, home_claim};
use openseat_studio_types::time::Timestamp;
use std::collections::BTreeSet;

struct Memory {
    cluster: Cluster,
    /// The last users of A and B.
    owners: Mutex<[UserId; 2]>,
    /// The files in the homes: the claim and the name.
    files: Mutex<BTreeSet<(String, String)>>,
    /// The token that each pod has mounted. It outlives the Secret.
    mounted: Mutex<BTreeMap<String, String>>,
}

impl Memory {
    async fn new() -> Self {
        Self {
            cluster: good().await,
            owners: Mutex::new([UserId::new(), UserId::new()]),
            files: Mutex::default(),
            mounted: Mutex::default(),
        }
    }

    fn claim(&self, account: &PosixIdentity) -> String {
        let [a, b] = *self.owners.lock().unwrap();
        home_claim(if account.name == "ada" { a } else { b })
    }
}

fn done<T: Send + 'static>(value: Result<T>) -> BoxFuture<'static, Result<T>> {
    Box::pin(async move { value })
}

impl Subject for Memory {
    fn launcher(&self, installation: InstallationId) -> Arc<dyn DynLauncher> {
        let mut launcher = KubernetesLauncher::new(Settings {
            installation,
            evidence: self.cluster.evidence.clone(),
            ..settings(CONFIG)
        });
        launcher.door = super::super::client::Door::to(self.cluster.api.client("sessions"));
        Arc::new(launcher)
    }

    fn backend(&self) -> Backend {
        self.cluster.launcher.settings.backend.clone()
    }

    fn base(&self) -> String {
        request(&self.cluster.launcher).base
    }

    fn accounts(&self) -> [PosixIdentity; 2] {
        [("ada", 200_001), ("bob", 200_002)].map(|(name, id)| PosixIdentity {
            uid: id,
            gid: id,
            name: name.into(),
            ..request(&self.cluster.launcher).identity
        })
    }

    fn owners(&self) -> [UserId; 2] {
        let next = [UserId::new(), UserId::new()];
        *self.owners.lock().unwrap() = next;
        next
    }

    fn profile(&self) -> ResourceProfile {
        request(&self.cluster.launcher).profile
    }

    fn now(&self) -> Timestamp {
        SystemClock.now()
    }

    fn cannot_run(&self) -> Vec<(&'static str, String)> {
        let why = "there is no kernel in this cluster";
        let cases = ["L13", "L14", "L15", "L16", "L17", "L18", "L19", "L23"];
        cases.map(|case| (case, why.to_owned())).into()
    }

    fn break_listing(&self, broken: bool) -> BoxFuture<'_, Result<()>> {
        if broken {
            let api = &self.cluster.api;
            api.fail("GET", "/pods", Fault::Proxy(502), usize::MAX);
        } else {
            self.cluster.api.mend();
        }
        done(Ok(()))
    }

    fn fork<'a>(&'a self, _: &'a ObjectRef) -> BoxFuture<'a, Result<()>> {
        done(Ok(()))
    }

    fn processes<'a>(&'a self, object: &'a ObjectRef) -> BoxFuture<'a, Result<usize>> {
        let pod = self.cluster.api.get("pods", object.name.as_str());
        done(Ok(if pod.is_some() { 3 } else { 0 }))
    }

    fn exit<'a>(&'a self, object: &'a ObjectRef, code: i32) -> BoxFuture<'a, Result<()>> {
        let end = json!({"exitCode": code, "reason": "Error",
            "finishedAt": "2026-12-30T10:00:00Z"});
        let session = json!([{"name": "session", "ready": false, "restartCount": 0,
            "image": "", "imageID": "", "state": {"terminated": end}}]);
        let name = object.name.as_str();
        self.cluster.api.edit("pods", name, |p| {
            p["status"] = json!({"phase": "Failed", "containerStatuses": session});
        });
        let said = [("2026-12-30T10:00:00Z", "it ends")];
        self.cluster.api.log(name, "session", &said);
        done(Ok(()))
    }

    fn placed_token<'a>(&'a self, name: &'a ObjectName) -> BoxFuture<'a, Result<Option<String>>> {
        let mut mounted = self.mounted.lock().unwrap();
        let now = self.cluster.token(name);
        if let Some(now) = now {
            mounted.insert(bootstrap_secret(name), now);
        }
        done(Ok(mounted.get(&bootstrap_secret(name)).cloned()))
    }

    fn write_home<'a>(
        &'a self,
        account: &'a PosixIdentity,
        file: &'a str,
    ) -> BoxFuture<'a, Result<()>> {
        let file = (self.claim(account), file.to_owned());
        self.files.lock().unwrap().insert(file);
        done(Ok(()))
    }

    fn home_has<'a>(
        &'a self,
        account: &'a PosixIdentity,
        file: &'a str,
    ) -> BoxFuture<'a, Result<Option<bool>>> {
        let claim = self.claim(account);
        let is_there = self.cluster.api.get("persistentvolumeclaims", &claim);
        let has = self.files.lock().unwrap().contains(&(claim, file.into()));
        done(Ok(is_there.map(|_| has)))
    }

    fn attempt<'a>(&'a self, _: Protection, _: &'a ObjectRef) -> BoxFuture<'a, Result<bool>> {
        done(Err(Error::unfinished("An attempt without a kernel")))
    }
}

/// LCON-06 as far as a cluster in memory can show it.
#[tokio::test]
async fn the_suite_passes_over_a_cluster_in_memory() {
    let memory = Memory::new().await;
    let report = conformance::run_all(&memory).await;
    println!("{report}");
    assert!(report.failures().is_empty(), "{report}");
    let passed = report.0.iter().filter(|r| r.2 == Verdict::Passed).count();
    assert_eq!(passed, 16);
}
