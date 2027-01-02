//! The boundary against a real cluster. Its namespace, rights and mapping are
//! made by whoever runs this, who also says what has to come out:
//!
//! - `OPENSEAT_STUDIO_TEST_KUBECONFIG`: a file with the token of the server's
//!   own account;
//! - `OPENSEAT_STUDIO_TEST_NAMESPACE`: the session namespace, with the shared
//!   claim `homes`;
//! - `OPENSEAT_STUDIO_TEST_EXPECT`: words of the fault that is to be found.
//!   Empty or unset: the boundary holds.

use super::boundary::{Expected, mapping, read};
use super::dry_run::{Run, Times};
use super::tests::{config, request};
use k8s_openapi::api::core::v1::{Pod, Secret};
use kube::api::{Api, DeleteParams, ListParams, LogParams, PostParams};
use kube::config::{Config, KubeConfigOptions, Kubeconfig};
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::image::ImageRef;
use openseat_studio_types::kubernetes::names::bootstrap_secret;
use openseat_studio_types::kubernetes::pod::AGENT_VOLUME;
use openseat_studio_types::units::Size;
use std::time::{Duration, Instant};

fn var(name: &str) -> String {
    std::env::var(format!("OPENSEAT_STUDIO_TEST_{name}")).unwrap_or_default()
}

async fn client() -> kube::Client {
    let file = Kubeconfig::read_from(var("KUBECONFIG")).expect("the kubeconfig of the test");
    let options = KubeConfigOptions::default();
    let config = Config::from_custom_kubeconfig(file, &options).await;
    kube::Client::try_from(config.unwrap()).unwrap()
}

/// AT-IDEN-07-2, AT-IDEN-07-4, AT-IDEN-07-5 and AT-IDEN-07-8, by what is
/// expected.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a cluster"]
async fn the_boundary_of_a_cluster() {
    let client = client().await;
    let mut config = config();
    config.session_namespace = var("NAMESPACE");
    let started = Instant::now();
    let deadline = started + Duration::from_secs(180);
    let expected = Expected {
        namespace: &config.session_namespace,
        claim: "homes",
        operators: &[],
    };
    let standing = read(&client, expected, deadline).await.unwrap();
    println!("read in {:?}: {:#?}", started.elapsed(), standing.broken);
    println!("exempt: {:#?}", standing.holders.exempt);
    let started = Instant::now();
    let run = Run {
        client: &client,
        config: &config,
        installation: InstallationId::new(),
        times: Times::default(),
        deadline,
    };
    let outcome = run.make().await.unwrap();
    println!("tried in {:?}: {outcome:#?}", started.elapsed());

    let broken = [standing.broken, outcome.broken].concat();
    let wanted = var("EXPECT");
    if wanted.is_empty() {
        assert!(broken.is_empty(), "{broken:?}");
    } else {
        assert!(broken.iter().any(|b| b.contains(&wanted)), "{broken:?}");
    }
    let pods: Api<Pod> = Api::namespaced(client, &config.session_namespace);
    let pods = pods.list(&ListParams::default()).await.unwrap();
    let names = pods.items.iter().filter_map(|p| p.metadata.name.as_deref());
    let made = names.filter(|n| n.starts_with("openseat-studio-probe-"));
    assert_eq!(made.count(), 0, "a dry run made a pod");
}

/// The commands of a pod whose agent is not there yet. They show what the
/// kernel gives the processes, and leave everything else of the pod alone.
fn with_plain_commands(pod: &mut Pod) {
    let spec = pod.spec.as_mut().unwrap();
    let shell = |line: &str| Some(vec!["/bin/sh".into(), "-c".into(), line.into()]);
    let [install, init] = spec.init_containers.as_mut().unwrap().as_mut_slice() else {
        panic!("two init containers");
    };
    install.command = shell(&format!("echo x > {}/x", AGENT_VOLUME.path));
    init.command = shell(
        "set -e; cd /run/openseat-studio-identity; echo \"$(id -u) $(id -g)\" > passwd; echo groups > group; test -d /home/openseat-studio",
    );
    let main = &mut spec.containers[0];
    main.command = shell(
        "set -e; echo \"ids $(id -u) $(id -g) $(id -G)\"; echo \"passwd $(cat /etc/passwd)\"
         echo mine > \"$HOME/.studio-try\"; echo \"owner $(stat -c %u:%g \"$HOME/.studio-try\")\"
         rm \"$HOME/.studio-try\"; for h in /home/openseat-studio/*; do ls \"$h\" > /dev/null 2>&1 && echo \"open $h\"; done
         test -r \"$OPENSEAT_STUDIO_AGENT_BOOTSTRAP\" && echo secret; touch /x 2> /dev/null || echo fixed
         ls /var/run/secrets 2> /dev/null || echo tokenless",
    );
    main.startup_probe = None;
    main.readiness_probe = None;
}

/// AT-IDEN-07-1: the pod of the template passes the policy and Pod Security
/// and runs as the person on their own home. `OPENSEAT_STUDIO_TEST_IMAGE` is
/// an image with a shell, by its digest, and `OPENSEAT_STUDIO_TEST_USER` the
/// name of the home of the first user in the mapping.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a cluster"]
async fn a_pod_of_the_template_runs_as_the_person() {
    let client = client().await;
    let namespace = var("NAMESPACE");
    let mut config = config();
    config.session_namespace.clone_from(&namespace);
    config.agent_image = ImageRef::parse(&var("IMAGE")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mapping = mapping(&client, &namespace, deadline).await.unwrap();
    let who = mapping.unwrap().people().next().unwrap();
    let mut request = request();
    request.owner = who.owner;
    request.base = var("IMAGE");
    request.identity.uid = who.uid;
    request.identity.gid = who.gid;
    request.identity.groups.clone_from(&who.groups);
    request.identity.name = var("USER");
    request.profile.memory = Size::parse("128MiB");
    let mut pod = crate::kubernetes::template::session_pod(&config, &request).unwrap();
    with_plain_commands(&mut pod);

    let name = request.object_name.as_str();
    let pods: Api<Pod> = Api::namespaced(client.clone(), &namespace);
    let secrets: Api<Secret> = Api::namespaced(client, &namespace);
    let secret: Secret = serde_json::from_value(serde_json::json!({
        "metadata": {"name": bootstrap_secret(&request.object_name)},
        "stringData": {"bootstrap.json": "{}"},
    }))
    .unwrap();
    secrets
        .create(&PostParams::default(), &secret)
        .await
        .unwrap();
    let made = pods.create(&PostParams::default(), &pod).await;
    let mut phase = String::new();
    let mut last = None;
    if made.is_ok() {
        for _ in 0..90 {
            last = pods.get(name).await.unwrap().status;
            phase = last.clone().and_then(|s| s.phase).unwrap_or_default();
            if ["Succeeded", "Failed"].contains(&phase.as_str()) {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    let log = pods.logs(name, &LogParams::default()).await;
    let gone = DeleteParams::default().grace_period(0);
    let _ = pods.delete(name, &gone).await;
    let _ = secrets
        .delete(secret.metadata.name.as_deref().unwrap(), &gone)
        .await;
    made.unwrap();

    let log = log.unwrap_or_else(|e| panic!("{e}: {last:#?}"));
    println!("{phase}\n{log}");
    let groups: Vec<_> = who.groups.iter().map(u32::to_string).collect();
    let (uid, gid) = (who.uid, who.gid);
    let wanted = format!(
        "ids {uid} {gid} {gid} {}\npasswd {uid} {gid}\nowner {uid}:{gid}\nopen /home/openseat-studio/{}\nsecret\nfixed\ntokenless\n",
        groups.join(" "),
        request.identity.name
    );
    assert_eq!((phase.as_str(), log), ("Succeeded", wanted));
}
