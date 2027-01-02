//! The objects of the admission boundary as they stand in the cluster
//! (KUBE-04, KINS-05). The operator installs them, and the server only reads.

use super::holders::{Grants, Holders, Myself};
use super::mapping::Mapping;
use k8s_openapi::api::admissionregistration::v1::{
    ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding,
};
use k8s_openapi::api::authentication::v1::SelfSubjectReview;
use k8s_openapi::api::core::v1::{ConfigMap, Namespace};
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::api::{Api, ListParams, PostParams};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::kubernetes::admission::JUDGED;
use openseat_studio_types::kubernetes::identity::Subject;
use openseat_studio_types::kubernetes::names::{
    ADMISSION_POLICY, CONTROL_ROLE, OWNER_MAPPING, POD_SECURITY_LABELS, POD_SECURITY_LEVEL,
    READBACK_ROLE, SHARED_HOME_KEY, admission_binding,
};
use std::collections::BTreeSet;
use std::time::Instant;

/// The label by which a binding selects its one namespace.
const NAMESPACE_NAME: &str = "kubernetes.io/metadata.name";
/// How many roles or bindings one answer has. Some clusters have thousands.
const PAGE: u32 = 500;

/// What the configuration says of the boundary of one backend.
#[derive(Clone, Copy, Debug)]
pub(in crate::kubernetes) struct Expected<'a> {
    pub namespace: &'a str,
    pub claim: &'a str,
    pub operators: &'a [Subject],
}

/// What was read, judged. The boundary stands where `broken` is empty.
#[derive(Clone, Debug, Default)]
pub(in crate::kubernetes) struct Standing {
    /// `None` where it is not there or cannot be read.
    pub mapping: Option<Mapping>,
    pub holders: Holders,
    /// Whether policy, binding and mapping are in the cluster as they are
    /// shipped, so that a dry run can show something.
    pub is_installed: bool,
    /// Each fault, for the operator.
    pub broken: Vec<String>,
}

/// An error of the client that says nothing about the boundary.
pub(super) fn unavailable(error: &kube::Error) -> Error {
    Error::new(
        ErrorCode::LauncherUnavailable,
        format!("The Kubernetes API gave no answer that can be used: {error}"),
    )
}

pub(super) fn too_late() -> Error {
    Error::new(
        ErrorCode::LauncherUnavailable,
        "The Kubernetes API did not answer in time.",
    )
    .with("deadline", true)
}

/// What a question about one object gives.
enum Found<T> {
    Here(T),
    Absent,
    Refused,
}

async fn ask<T>(what: impl Future<Output = kube::Result<T>>) -> Result<Found<T>> {
    match what.await {
        Ok(object) => Ok(Found::Here(object)),
        Err(kube::Error::Api(status)) if status.code == 404 => Ok(Found::Absent),
        Err(kube::Error::Api(status)) if status.code == 403 => Ok(Found::Refused),
        Err(error) => Err(unavailable(&error)),
    }
}

async fn all<K>(api: Api<K>) -> kube::Result<Vec<K>>
where
    K: Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    let mut out = Vec::new();
    let mut page = ListParams::default().limit(PAGE);
    loop {
        let list = api.list(&page).await?;
        out.extend(list.items);
        match list.metadata.continue_.filter(|c| !c.is_empty()) {
            Some(token) => page = page.continue_token(&token),
            None => return Ok(out),
        }
    }
}

async fn grants(client: &kube::Client, namespace: &str) -> kube::Result<Grants> {
    let (roles, bindings, cluster_roles, cluster_bindings) = tokio::try_join!(
        all(Api::<Role>::namespaced(client.clone(), namespace)),
        all(Api::<RoleBinding>::namespaced(client.clone(), namespace)),
        all(Api::<ClusterRole>::all(client.clone())),
        all(Api::<ClusterRoleBinding>::all(client.clone())),
    )?;
    Ok(Grants {
        roles,
        bindings,
        cluster_roles,
        cluster_bindings,
    })
}

/// Asks the cluster who the server is. Every account may, and the name of
/// the account is nowhere in the configuration.
async fn myself(client: &kube::Client) -> kube::Result<Myself> {
    let api: Api<SelfSubjectReview> = Api::all(client.clone());
    let params = PostParams::default();
    let review = api.create(&params, &SelfSubjectReview::default()).await?;
    let info = review.status.and_then(|s| s.user_info);
    Ok(info.map(Myself::of).unwrap_or_default())
}

/// The mapping as it stands now.
pub(in crate::kubernetes) async fn mapping(
    client: &kube::Client,
    namespace: &str,
    deadline: Instant,
) -> Result<Result<Mapping, String>> {
    let api: Api<ConfigMap> = Api::namespaced(client.clone(), namespace);
    let asked = tokio::time::timeout_at(deadline.into(), ask(api.get(OWNER_MAPPING)));
    Ok(match asked.await.map_err(|_| too_late())?? {
        Found::Here(object) => Ok(Mapping::of(object)),
        Found::Absent => Err(format!(
            "the owner mapping {OWNER_MAPPING} is not in the namespace {namespace}"
        )),
        Found::Refused => Err(format!(
            "the owner mapping cannot be read: the Role {CONTROL_ROLE} lacks it"
        )),
    })
}

/// Reads the whole boundary and judges it.
pub(in crate::kubernetes) async fn read(
    client: &kube::Client,
    expected: Expected<'_>,
    deadline: Instant,
) -> Result<Standing> {
    let namespace = expected.namespace;
    let binding = admission_binding(namespace);
    let policies: Api<ValidatingAdmissionPolicy> = Api::all(client.clone());
    let bindings: Api<ValidatingAdmissionPolicyBinding> = Api::all(client.clone());
    let namespaces: Api<Namespace> = Api::all(client.clone());
    let whole = async {
        tokio::try_join!(
            mapping(client, namespace, deadline),
            ask(policies.get(ADMISSION_POLICY)),
            ask(bindings.get(&binding)),
            ask(namespaces.get(namespace)),
            ask(grants(client, namespace)),
            ask(myself(client)),
        )
    };
    let whole = tokio::time::timeout_at(deadline.into(), whole).await;
    let (mapping, policy, bound, space, grants, myself) = whole.map_err(|_| too_late())??;

    let mut out = Standing::default();
    // One grant is missing, so one line says so and not four.
    let mut no_readback = false;
    let is_there = matches!((&policy, &bound), (Found::Here(_), Found::Here(_)));
    match policy {
        Found::Here(policy) => out.broken.extend(wrong_policy(&policy)),
        Found::Absent => out
            .broken
            .push(format!("the policy {ADMISSION_POLICY} is not installed")),
        Found::Refused => no_readback = true,
    }
    match bound {
        Found::Here(bound) => out.broken.extend(wrong_binding(&bound, namespace)),
        Found::Absent => out
            .broken
            .push(format!("the binding {binding} is not installed")),
        Found::Refused => no_readback = true,
    }
    out.is_installed = is_there && out.broken.is_empty() && mapping.is_ok();
    match space {
        Found::Here(space) => out.broken.extend(wrong_namespace(&space, namespace)),
        Found::Absent => out
            .broken
            .push(format!("the namespace {namespace} is not there")),
        Found::Refused => out.broken.push(format!(
            "the labels of the namespace {namespace} cannot be read: the Role {CONTROL_ROLE} lacks it"
        )),
    }
    match mapping {
        Ok(mapping) => {
            out.broken.extend(wrong_claim(&mapping, expected.claim));
            out.mapping = Some(mapping);
        }
        Err(why) => out.broken.push(why),
    }
    let myself = match myself {
        Found::Here(myself) if myself.is_known() => Some(myself),
        _ => {
            out.broken
                .push("the cluster does not say which account the Studio has".into());
            None
        }
    };
    match (grants, myself) {
        (Found::Here(grants), Some(myself)) => {
            out.holders = grants.judge(&myself, expected.operators);
            let others = out.holders.others.iter();
            out.broken
                .extend(others.map(|o| format!("a holder that is not exempt: {o}")));
        }
        (Found::Here(_), None) => {}
        _ => no_readback = true,
    }
    if no_readback {
        out.broken.push(format!(
            "the ClusterRole {READBACK_ROLE} is not granted to the Studio, so the policy and the holders of rights cannot be read"
        ));
    }
    Ok(out)
}

fn is_open(selector: Option<&LabelSelector>) -> bool {
    selector.is_none_or(|s| {
        s.match_labels.as_ref().is_none_or(|l| l.is_empty())
            && s.match_expressions.as_ref().is_none_or(Vec::is_empty)
    })
}

/// Whether the policy fails closed and looks at everything that it is to
/// judge. What it says of a pod, the dry runs show; an update they cannot.
fn wrong_policy(policy: &ValidatingAdmissionPolicy) -> Vec<String> {
    let mut out = Vec::new();
    let mut wrong = |what: &str| out.push(format!("the policy {ADMISSION_POLICY} {what}"));
    let Some(spec) = &policy.spec else {
        wrong("is empty");
        return out;
    };
    if spec.failure_policy.as_deref() != Some("Fail") {
        wrong("does not fail closed: failurePolicy is not Fail");
    }
    let kind = spec.param_kind.as_ref();
    let kind = kind.map(|k| (k.api_version.as_deref(), k.kind.as_deref()));
    if kind != Some((Some("v1"), Some("ConfigMap"))) {
        wrong("does not take the owner mapping as its parameter");
    }
    if spec
        .match_conditions
        .as_ref()
        .is_some_and(|c| !c.is_empty())
    {
        wrong("has matchConditions, so it does not judge every pod");
    }
    let Some(matched) = &spec.match_constraints else {
        wrong("matches nothing");
        return out;
    };
    let is_narrow = !is_open(matched.namespace_selector.as_ref())
        || !is_open(matched.object_selector.as_ref())
        || matched
            .exclude_resource_rules
            .as_ref()
            .is_some_and(|r| !r.is_empty());
    if is_narrow {
        wrong("leaves some pods out");
    }
    let rules = matched.resource_rules.as_deref().unwrap_or_default();
    let mut judged = BTreeSet::new();
    for rule in rules {
        let has = |list: &Option<Vec<String>>, wanted: &str| {
            let mut all = list.iter().flatten();
            all.any(|i| i == wanted || i == "*")
        };
        let of_pods = has(&rule.api_groups, "") && has(&rule.api_versions, "v1");
        // A rule for objects by their names leaves the others out.
        let is_whole = rule.resource_names.as_ref().is_none_or(Vec::is_empty)
            && rule.scope.as_deref().is_none_or(|s| s != "Cluster");
        if !of_pods || !is_whole {
            continue;
        }
        for (resource, operations) in JUDGED {
            let named = rule.resources.iter().flatten().any(|r| r == resource);
            let of = operations.iter().filter(|o| has(&rule.operations, o));
            judged.extend(of.filter(|_| named).map(|o| (resource, *o)));
        }
    }
    for (resource, operations) in JUDGED {
        for operation in operations {
            if !judged.contains(&(resource, operation)) {
                wrong(&format!("does not judge {operation} of {resource}"));
            }
        }
    }
    out
}

fn wrong_binding(binding: &ValidatingAdmissionPolicyBinding, namespace: &str) -> Vec<String> {
    let name = admission_binding(namespace);
    let mut out = Vec::new();
    let mut wrong = |what: &str| out.push(format!("the binding {name} {what}"));
    let Some(spec) = &binding.spec else {
        wrong("is empty");
        return out;
    };
    if spec.policy_name.as_deref() != Some(ADMISSION_POLICY) {
        wrong("is for another policy");
    }
    let mut actions = spec.validation_actions.iter().flatten();
    if !actions.any(|a| a == "Deny") {
        wrong("does not deny: validationActions lacks Deny");
    }
    let is_ours = spec.param_ref.as_ref().is_some_and(|p| {
        p.name.as_deref() == Some(OWNER_MAPPING)
            && p.namespace.as_deref() == Some(namespace)
            && p.selector.is_none()
    });
    if !is_ours {
        wrong("does not take the owner mapping of this namespace");
    }
    let missing = spec.param_ref.as_ref();
    let missing = missing.and_then(|p| p.parameter_not_found_action.as_deref());
    if missing != Some("Deny") {
        wrong("does not fail closed: parameterNotFoundAction is not Deny");
    }
    let is_whole = spec.match_resources.as_ref().is_some_and(|m| {
        let selector = m.namespace_selector.as_ref();
        let labels = selector.and_then(|s| s.match_labels.as_ref());
        let one = labels
            .is_some_and(|l| l.len() == 1 && l.get(NAMESPACE_NAME).is_some_and(|n| n == namespace));
        let plain = |s: &LabelSelector| s.match_expressions.as_ref().is_none_or(Vec::is_empty);
        let rules = [&m.resource_rules, &m.exclude_resource_rules];
        one && selector.is_some_and(plain)
            && is_open(m.object_selector.as_ref())
            && rules.iter().all(|r| r.as_ref().is_none_or(Vec::is_empty))
    });
    if !is_whole {
        wrong("does not select exactly every pod of this namespace");
    }
    out
}

/// The policy says nothing of host namespaces, privileges and capabilities.
fn wrong_namespace(space: &Namespace, name: &str) -> Option<String> {
    let [enforce, ..] = POD_SECURITY_LABELS;
    let labels = space.metadata.labels.as_ref();
    let level = labels.and_then(|l| l.get(enforce)).map(String::as_str);
    (level != Some(POD_SECURITY_LEVEL)).then(|| {
        let level = level.unwrap_or("absent");
        format!(
            "the namespace {name} does not enforce the profile {POD_SECURITY_LEVEL}: the label {enforce} is {level}"
        )
    })
}

fn wrong_claim(mapping: &Mapping, wanted: &str) -> Option<String> {
    let claim = mapping.claim().unwrap_or("absent");
    (claim != wanted).then(|| {
        format!(
            "the key {SHARED_HOME_KEY} of the owner mapping is {claim}, and shared_home_claim is {wanted}"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Cluster, NAMESPACE, silent, soon};
    use super::*;
    use serde_json::{Value, json};

    const POLICY: &str = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/openseat-studio-directory-identity";
    const BINDING: &str = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/openseat-studio-directory-identity-campus";
    const SPACE: &str = "/api/v1/namespaces/campus";
    const MAPPING: &str = "/api/v1/namespaces/campus/configmaps/openseat-studio-owner-mapping";

    async fn judged(cluster: &Cluster) -> Standing {
        let expected = Expected {
            namespace: NAMESPACE,
            claim: "homes",
            operators: &[],
        };
        read(&cluster.client(), expected, soon()).await.unwrap()
    }

    #[tokio::test]
    async fn the_boundary_as_it_is_shipped_stands() {
        let found = judged(&Cluster::good()).await;
        assert_eq!(found.broken, [""; 0]);
        assert_eq!(found.mapping.unwrap().version, "7");
        assert!(!found.holders.exempt.is_empty());
    }

    /// AT-IDEN-07-4, NT-KUBE-03d: whatever opens the boundary is named.
    #[tokio::test]
    async fn at_iden_07_4_each_change_that_opens_it_is_found() {
        let rules = "/spec/matchConstraints/resourceRules/0";
        let changes: Vec<(&str, String, Value, &str)> = vec![
            (
                POLICY,
                "/spec/failurePolicy".into(),
                json!("Ignore"),
                "failurePolicy",
            ),
            (POLICY, "/spec/paramKind".into(), Value::Null, "parameter"),
            (
                POLICY,
                "/spec/matchConditions".into(),
                json!([{"name": "x", "expression": "false"}]),
                "matchConditions",
            ),
            (
                POLICY,
                "/spec/matchConstraints/objectSelector".into(),
                json!({"matchLabels": {"a": "b"}}),
                "leaves some pods out",
            ),
            (
                POLICY,
                "/spec/matchConstraints/excludeResourceRules".into(),
                json!([{"resources": ["pods"]}]),
                "leaves some pods out",
            ),
            (
                POLICY,
                format!("{rules}/operations"),
                json!(["CREATE"]),
                "UPDATE of pods",
            ),
            (
                POLICY,
                format!("{rules}/resourceNames"),
                json!(["a"]),
                "CREATE of pods",
            ),
            (
                POLICY,
                format!("{rules}/resources"),
                json!(["pods/ephemeralcontainers"]),
                "of pods",
            ),
            (
                BINDING,
                "/spec/policyName".into(),
                json!("other"),
                "another policy",
            ),
            (
                BINDING,
                "/spec/validationActions".into(),
                json!(["Warn"]),
                "validationActions",
            ),
            (
                BINDING,
                "/spec/paramRef/parameterNotFoundAction".into(),
                json!("Allow"),
                "NotFound",
            ),
            (
                BINDING,
                "/spec/paramRef/name".into(),
                json!("other"),
                "owner mapping",
            ),
            (
                BINDING,
                "/spec/paramRef/namespace".into(),
                json!("other"),
                "owner mapping",
            ),
            (
                BINDING,
                "/spec/matchResources/namespaceSelector/matchLabels".into(),
                json!({"kubernetes.io/metadata.name": "other"}),
                "every pod of this namespace",
            ),
            (
                BINDING,
                "/spec/matchResources/objectSelector".into(),
                json!({"matchLabels": {"a": "b"}}),
                "every pod of this namespace",
            ),
            (SPACE, "/metadata/labels".into(), json!({}), "is absent"),
            (
                SPACE,
                "/metadata/labels".into(),
                json!({"pod-security.kubernetes.io/enforce": "baseline"}),
                "baseline",
            ),
            (
                MAPPING,
                "/data/shared-home-claim".into(),
                json!("other"),
                "shared_home_claim",
            ),
            (MAPPING, "/data".into(), json!({}), "is absent"),
        ];
        for (path, pointer, value, says) in changes {
            let cluster = Cluster::good();
            cluster.change(path, &pointer, value);
            let broken = judged(&cluster).await.broken;
            assert!(!broken.is_empty(), "{pointer}");
            assert!(broken.iter().any(|b| b.contains(says)), "{broken:?}");
        }
    }

    #[tokio::test]
    async fn what_is_absent_or_cannot_be_read_is_named() {
        let forbidden = "/apis/rbac.authorization.k8s.io/v1/clusterroles";
        for (path, code, says) in [
            (
                POLICY,
                404,
                "the policy openseat-studio-directory-identity is not installed",
            ),
            (BINDING, 404, "identity-campus is not installed"),
            (
                MAPPING,
                404,
                "owner mapping openseat-studio-owner-mapping is not in",
            ),
            (SPACE, 404, "is not there"),
            (POLICY, 403, "openseat-studio-directory-readback"),
            (forbidden, 403, "openseat-studio-directory-readback"),
            (MAPPING, 403, "openseat-studio-control lacks it"),
            (SPACE, 403, "openseat-studio-control lacks it"),
        ] {
            let cluster = Cluster::good();
            cluster.fail(path, code);
            let broken = judged(&cluster).await.broken;
            assert_eq!(broken.len(), 1, "{path} {code}: {broken:?}");
            assert!(broken[0].contains(says), "{broken:?}");
        }
    }

    /// A cluster that does not answer has not said that the boundary is open.
    #[tokio::test]
    async fn no_answer_is_no_judgement() {
        let cluster = Cluster::good();
        cluster.fail(POLICY, 500);
        let expected = Expected {
            namespace: NAMESPACE,
            claim: "homes",
            operators: &[],
        };
        let error = read(&cluster.client(), expected, soon()).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherUnavailable);
        let soon = Instant::now() + std::time::Duration::from_millis(50);
        let error = read(&silent(), expected, soon).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    }
}
