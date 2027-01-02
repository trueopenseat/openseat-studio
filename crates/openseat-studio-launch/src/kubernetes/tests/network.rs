//! Which policies of the namespace are the Studio's, and what is said of the
//! network without them.

use super::super::fake_api::Fault;
use super::*;
use openseat_studio_types::kubernetes::names::POLICY_EGRESS;

async fn foreign(cluster: &Cluster) -> Vec<String> {
    let facts = cluster.launcher.network_facts(soon()).await;
    facts.unwrap().foreign_policies
}

/// Whether one more policy with this selector counts as one that is not the
/// Studio's.
async fn is_counted(selector: Value) -> bool {
    let cluster = good().await;
    let object = json!({"metadata": {"name": "more", "namespace": "sessions"},
        "spec": {"podSelector": selector, "ingress": [{}]}});
    cluster.api.put("networkpolicies", object);
    foreign(&cluster).await == ["more"]
}

#[tokio::test]
async fn a_policy_counts_unless_it_can_select_no_session_pod() {
    let managed = "studio.openseat.eu/managed-by";
    let counted = [
        json!({}),
        json!({"matchLabels": {}}),
        json!({"matchLabels": {managed: PRODUCT}}),
        json!({"matchLabels": {LABEL_SESSION: "01900000-0000-7000-8000-000000000001"}}),
        json!({"matchExpressions": [{"key": managed, "operator": "Exists"}]}),
        json!({"matchExpressions": [{"key": managed, "operator": "In",
            "values": ["other", PRODUCT]}]}),
        json!({"matchExpressions": [{"key": "app", "operator": "DoesNotExist"}]}),
        json!({"matchExpressions": [{"key": "app", "operator": "NotIn", "values": ["db"]}]}),
        json!({"matchExpressions": [{"key": managed, "operator": "Unheard"}]}),
    ];
    for selector in counted {
        assert!(is_counted(selector.clone()).await, "{selector}");
    }
    let others = [
        json!({"matchLabels": {"app": "db"}}),
        json!({"matchLabels": {managed: PRODUCT, "app": "db"}}),
        json!({"matchLabels": {managed: "other"}}),
        json!({"matchExpressions": [{"key": managed, "operator": "DoesNotExist"}]}),
        json!({"matchExpressions": [{"key": managed, "operator": "NotIn",
            "values": [PRODUCT]}]}),
        json!({"matchExpressions": [{"key": "app", "operator": "Exists"}]}),
    ];
    for selector in others {
        assert!(!is_counted(selector.clone()).await, "{selector}");
    }
}

/// A policy with a name of the Studio that opens more than it should is no
/// policy of the Studio.
#[tokio::test]
async fn a_name_makes_no_policy_of_the_studio() {
    assert!(foreign(&good().await).await.is_empty());
    type Edit = fn(&mut Value);
    let edits: [(&str, Edit); 11] = [
        (POLICY_DENY, |s| s["policyTypes"] = json!(["Ingress"])),
        (POLICY_DENY, |s| s["egress"] = json!([{}])),
        (POLICY_DENY, |s| s["ingress"] = json!([{}])),
        (POLICY_DNS, |s| s["egress"][0]["to"] = json!([])),
        (POLICY_DNS, |s| {
            s["egress"][0]["to"][0]["podSelector"] = json!({})
        }),
        (POLICY_DNS, |s| {
            s["egress"][0]["to"] = json!([{"ipBlock": {"cidr": "0.0.0.0/0"}}]);
        }),
        (POLICY_DNS, |s| {
            s["egress"][0]["ports"] = json!([{"port": 443}])
        }),
        (POLICY_AGENT, |s| s["egress"][0]["ports"] = json!([])),
        (POLICY_AGENT, |s| {
            s["egress"][0]["ports"] = json!([{"port": 1, "endPort": 65535}]);
        }),
        (POLICY_AGENT, |s| {
            s["egress"][0]["to"] = json!([{"ipBlock": {"cidr": "169.254.169.254/32"}}]);
        }),
        (POLICY_AGENT, |s| {
            s["egress"].as_array_mut().unwrap().push(json!({}));
        }),
    ];
    for (at, (name, edit)) in edits.into_iter().enumerate() {
        let cluster = good().await;
        let change = |p: &mut Value| edit(&mut p["spec"]);
        cluster.api.edit("networkpolicies", name, change);
        assert_eq!(foreign(&cluster).await, [name], "{at}");
        // Nobody can record it away: the policies are open by themselves.
        cluster.record().await;
        let error = cluster
            .start(&request(&cluster.launcher))
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherProtectionMissing);
        assert!(error.message.contains(name), "{}", error.message);
    }
}

/// The API writes a policy in its own way. That is no difference.
#[tokio::test]
async fn the_ways_to_write_one_policy_are_the_same() {
    let cluster = good().await;
    cluster.api.edit("networkpolicies", POLICY_DENY, |p| {
        p["spec"]["policyTypes"] = json!(["Egress", "Ingress"]);
        p["spec"]["egress"] = json!([]);
    });
    cluster.api.edit("networkpolicies", POLICY_AGENT, |p| {
        p["spec"]["egress"][0]["ports"] = json!([{"port": 443}]);
        p["spec"]["egress"][0]["to"] = json!([{"ipBlock": {"cidr": "192.0.2.7/32"}}]);
    });
    assert!(foreign(&cluster).await.is_empty());
}

#[tokio::test]
async fn the_way_out_is_the_one_of_the_configuration() {
    let config = CONFIG.replace(
        "default = true",
        "default = true\negress_destinations = [\"0.0.0.0/0\", \"::/0\"]",
    );
    let cluster = good_of(&config).await;
    let state = async |cluster: &Cluster| {
        let answer = Launcher::capabilities(&cluster.launcher).await.unwrap();
        answer.protections[&Protection::NetworkPolicy].clone()
    };
    // The key is set and the policy is not there.
    assert_eq!(state(&cluster).await.established, Established::Partial);
    let to = json!([
        {"ipBlock": {"cidr": "0.0.0.0/0", "except": ["192.168.0.0/16", "10.0.0.0/8",
            "100.64.0.0/10", "168.63.129.16/32", "169.254.0.0/16", "172.16.0.0/12"]}},
        {"ipBlock": {"cidr": "2000::/3"}},
    ]);
    let spec = json!({"policyTypes": ["Egress"], "egress": [{"to": to}]});
    cluster
        .api
        .put("networkpolicies", policy(POLICY_EGRESS, &spec));
    cluster.record().await;
    assert_eq!(state(&cluster).await.established, Established::Derived);
    // One exception less opens the cluster itself.
    cluster.api.edit("networkpolicies", POLICY_EGRESS, |p| {
        let except = &mut p["spec"]["egress"][0]["to"][0]["ipBlock"]["except"];
        except.as_array_mut().unwrap().pop();
    });
    cluster.record().await;
    assert_eq!(state(&cluster).await.established, Established::Missing);
    // Without the key nothing of it may be there.
    let closed = good().await;
    closed
        .api
        .put("networkpolicies", policy(POLICY_EGRESS, &spec));
    assert_eq!(foreign(&closed).await, [POLICY_EGRESS]);
}

/// A test is good for the policies and the cluster that it was made with.
#[tokio::test]
async fn a_record_is_for_what_is_there() {
    let cluster = good().await;
    let state = async || {
        let answer = Launcher::capabilities(&cluster.launcher).await.unwrap();
        answer.protections[&Protection::NetworkPolicy].established
    };
    assert_eq!(state().await, Established::Derived);
    cluster.api.edit("networkpolicies", POLICY_AGENT, |p| {
        p["spec"]["egress"][0]["ports"][0]["port"] = json!(9000);
    });
    assert_eq!(state().await, Established::Partial);
    cluster.record().await;
    assert_eq!(state().await, Established::Derived);
    cluster.api.version("1", "34", "v1.34.0");
    assert_eq!(state().await, Established::Partial);
    cluster.record().await;
    cluster.api.remove("networkpolicies", POLICY_DENY);
    assert_eq!(state().await, Established::Missing);
}

/// The list of the policies comes in pages, and one that is cut is no list.
#[tokio::test]
async fn every_page_of_the_policies_counts() {
    let cluster = good().await;
    for n in 0..150 {
        let spec = json!({"podSelector": {}, "ingress": [{}]});
        let name = format!("a-{n:03}");
        let object = json!({"metadata": {"name": name, "namespace": "sessions"}, "spec": spec});
        cluster.api.put("networkpolicies", object);
    }
    assert_eq!(foreign(&cluster).await.len(), 150);
    cluster
        .api
        .fail_after(1, "GET", "/networkpolicies", Fault::Cut, 1);
    assert!(cluster.launcher.network_facts(soon()).await.is_err());
}
