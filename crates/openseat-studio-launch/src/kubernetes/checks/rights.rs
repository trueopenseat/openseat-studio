//! CHK-KUBE-03: the Role of the Studio is the table of KINS-02, no right more
//! and none less, and nothing else gives the Studio any.
//!
//! On a good default installation the Studio may not read its Role. It asks
//! the cluster for one right after the other there, which every account may by
//! default, and the operator asks for more with `can-i.sh`.

use super::account::{Bound, Reach};
use super::{Findings, Seen, all, ask};
use crate::external::clean;
use crate::kubernetes::{KubernetesLauncher, client};
use k8s_openapi::api::authentication::v1::SelfSubjectReview;
use k8s_openapi::api::authorization::v1::{
    ResourceAttributes, SelfSubjectAccessReview, SelfSubjectAccessReviewSpec,
    SubjectAccessReviewStatus,
};
use k8s_openapi::api::rbac::v1::{
    ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, RoleRef,
};
use kube::api::{Api, PostParams};
use openseat_studio_types::error::{ErrorCode, Result};
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::kubernetes::names::{CONTROL_ROLE, READBACK_ROLE};
use openseat_studio_types::kubernetes::role::{
    READBACK, REFUSED_EVERYWHERE, REFUSED_HERE, Rule, STORAGE_READBACK, Which, role,
};
use std::collections::BTreeSet;
use std::time::Instant;

const REPAIR: &str = "apply the manifests of packaging/kubernetes again, and run can-i.sh there";
const TAKE: &str = "take these rights away: whoever takes the Studio over would have them";
/// How many questions are open at once.
const AT_ONCE: usize = 8;
/// How many rights one line names. An account with all of them has over 70.
const NAMED: usize = 8;

/// One verb over one kind, and over one object of it where a name is there.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Right {
    group: String,
    resource: String,
    verb: String,
    name: Option<String>,
}

impl Right {
    fn text(&self) -> String {
        let (verb, resource) = (&self.verb, &self.resource);
        match &self.name {
            None => format!("{verb} {resource}"),
            Some(name) => format!("{verb} {resource}/{name}"),
        }
    }
}

pub(super) async fn probe(launcher: &KubernetesLauncher, deadline: Instant) -> Result<Findings> {
    let client = client::connect(launcher, deadline).await?;
    let config = launcher.config();
    let (namespace, mode) = (config.session_namespace.as_str(), config.identity_mode());
    let word = match mode {
        IdentityMode::Allocated => "",
        IdentityMode::Directory => " directory",
    };
    let by_hand = format!(
        "sh packaging/kubernetes/can-i.sh {namespace}{word} asks the cluster for every right, as the operator"
    );
    let mut out = Findings::default();
    let roles: Api<Role> = Api::namespaced(client.clone(), namespace);
    match ask(launcher, roles.get(CONTROL_ROLE)).await? {
        Seen::Here(found) => {
            let wanted = rights(&role(mode), namespace);
            compare(
                &format!("the Role {CONTROL_ROLE}"),
                found.rules,
                &wanted,
                &mut out,
            );
        }
        Seen::Absent => out.problem(
            format!(
                "the Role {CONTROL_ROLE} is not in the namespace {namespace} ({})",
                ErrorCode::KubernetesRoleInsufficient
            ),
            REPAIR,
        ),
        Seen::Refused => {
            ask_for_each(&client, namespace, mode, &by_hand, &mut out).await;
            return Ok(out);
        }
    }
    bindings(launcher, &client, &by_hand, &mut out).await?;
    Ok(out)
}

/// One right that the Studio has to have or must not have.
#[derive(Clone)]
struct Question {
    right: Right,
    /// Without one it is asked for all namespaces.
    namespace: Option<String>,
    wanted: bool,
}

impl Question {
    fn text(&self) -> String {
        let right = self.right.text();
        // The same kinds are asked for in the session namespace as well.
        let has_two = ["pods", "secrets"].contains(&self.right.resource.as_str());
        match &self.namespace {
            None if has_two => format!("{right} in every namespace"),
            _ => right,
        }
    }

    fn review(&self) -> SelfSubjectAccessReview {
        let Right {
            group,
            resource,
            verb,
            name,
        } = self.right.clone();
        let (resource, sub) = match resource.split_once('/') {
            Some((resource, sub)) => (resource.to_owned(), Some(sub.to_owned())),
            None => (resource, None),
        };
        SelfSubjectAccessReview {
            spec: SelfSubjectAccessReviewSpec {
                resource_attributes: Some(ResourceAttributes {
                    namespace: self.namespace.clone(),
                    group: Some(group),
                    resource: Some(resource),
                    subresource: sub,
                    verb: Some(verb),
                    name,
                    ..ResourceAttributes::default()
                }),
                ..SelfSubjectAccessReviewSpec::default()
            },
            ..SelfSubjectAccessReview::default()
        }
    }
}

fn questions(namespace: &str, mode: IdentityMode) -> Vec<Question> {
    let of = |table: &[Rule], is_here: bool, wanted: bool| {
        let all = rights(table, namespace).into_iter();
        let one = |right| Question {
            right,
            namespace: is_here.then(|| namespace.to_owned()),
            wanted,
        };
        all.map(one).collect::<Vec<_>>()
    };
    let mut all = of(&role(mode), true, true);
    if mode == IdentityMode::Directory {
        all.extend(of(&READBACK, false, true));
    }
    all.extend(of(&REFUSED_HERE, true, false));
    all.extend(of(&REFUSED_EVERYWHERE, false, false));
    all
}

/// Asks the cluster for each right by itself. The judgement is that of the
/// Hub, `crates/openseat-exec/src/kubernetes/protect.rs` at
/// 489131b37549fe6f0b7360abc048ff3f370f41a9 (Apache-2.0, see NOTICE): a right
/// is there, or it is not, or the cluster could not say. The first question
/// that fails ends the asking.
async fn ask_for_each(
    client: &kube::Client,
    namespace: &str,
    mode: IdentityMode,
    by_hand: &str,
    out: &mut Findings,
) {
    let all = questions(namespace, mode);
    let (mut missing, mut more, mut unknown) = (Vec::new(), Vec::new(), None);
    for some in all.chunks(AT_ONCE) {
        let open: Vec<_> = some
            .iter()
            .map(|question| {
                let api: Api<SelfSubjectAccessReview> = Api::all(client.clone());
                let review = question.review();
                tokio::spawn(async move { api.create(&PostParams::default(), &review).await })
            })
            .collect();
        for (question, answer) in some.iter().zip(open) {
            let status = match answer.await {
                Ok(Ok(review)) => review.status.unwrap_or_default(),
                Ok(Err(error)) => return hidden(&client::told(&error), by_hand, out),
                Err(error) => return hidden(&client::told(&error), by_hand, out),
            };
            match status {
                SubjectAccessReviewStatus { allowed: true, .. } if !question.wanted => {
                    more.push(question.text());
                }
                SubjectAccessReviewStatus { allowed: true, .. } => {}
                SubjectAccessReviewStatus {
                    evaluation_error: Some(why),
                    denied: None | Some(false),
                    ..
                } => {
                    unknown.get_or_insert_with(|| format!("{}: {why}", question.text()));
                }
                _ if question.wanted => missing.push(question.text()),
                _ => {}
            }
        }
    }
    let code = ErrorCode::KubernetesRoleInsufficient;
    if !missing.is_empty() {
        let missing = first(&missing);
        out.problem(format!("the Studio lacks {missing} ({code})"), REPAIR);
    }
    if !more.is_empty() {
        let more = first(&more);
        out.problem(
            format!("the Studio holds more than it should: {more} ({code})"),
            TAKE,
        );
    }
    if let Some(unknown) = unknown {
        hidden(&unknown, by_hand, out);
    } else if missing.is_empty() && more.is_empty() {
        let (needs, must_not): (Vec<_>, Vec<_>) = all.iter().partition(|q| q.wanted);
        out.ok(format!(
            "the cluster says that the Studio has every right that it needs, which are {}, and \
             none of the {} that it must not have; a list of names is no proof that there is no \
             other, and {by_hand}",
            needs.len(),
            must_not.len()
        ));
    }
}

fn first(rights: &[String]) -> String {
    let shown = rights[..rights.len().min(NAMED)].join(", ");
    match rights.len().saturating_sub(NAMED) {
        0 => shown,
        rest => format!("{shown} and {rest} more"),
    }
}

/// The cluster does not say what the Studio may do.
fn hidden(why: &str, by_hand: &str, out: &mut Findings) {
    out.not_permitted(
        format!(
            "not verified: the Studio may not read its own Role {CONTROL_ROLE}, which is as it \
             should be, and the cluster does not tell it its rights ({why}); the can-i questions \
             of the operator show what it holds"
        ),
        by_hand,
    );
}

/// Looks for everything that gives the Studio a right here.
async fn bindings(
    launcher: &KubernetesLauncher,
    client: &kube::Client,
    by_hand: &str,
    out: &mut Findings,
) -> Result<()> {
    let config = launcher.config();
    let namespace = config.session_namespace.as_str();
    let here: Api<RoleBinding> = Api::namespaced(client.clone(), namespace);
    let everywhere: Api<ClusterRoleBinding> = Api::all(client.clone());
    let reviews: Api<SelfSubjectReview> = Api::all(client.clone());
    let (params, review) = (PostParams::default(), SelfSubjectReview::default());
    let (here, everywhere, review) = tokio::try_join!(
        ask(launcher, all(here, "")),
        ask(launcher, all(everywhere, "")),
        ask(launcher, reviews.create(&params, &review)),
    )?;
    let info = match review {
        Seen::Here(review) => review.status.and_then(|s| s.user_info),
        _ => None,
    };
    let (Seen::Here(here), Seen::Here(everywhere), Some(info)) = (here, everywhere, info) else {
        out.not_permitted(
            "not verified: the Studio may not read which roles are bound to it, so it can hold \
             more than its Role says",
            by_hand,
        );
        return Ok(());
    };
    let code = ErrorCode::KubernetesRoleInsufficient;
    let (user, groups) = (
        info.username.unwrap_or_default(),
        info.groups.unwrap_or_default(),
    );
    let shown = clean(&user);
    if groups.iter().any(|g| g == "system:masters") {
        out.problem(
            format!(
                "the Studio is {shown} in the group system:masters, which no Role limits ({code})"
            ),
            "give the Studio the account openseat-studio-control",
        );
    }
    let all = here.into_iter().map(Bound::from);
    let mut is_bound = false;
    for bound in all.chain(everywhere.into_iter().map(Bound::from)) {
        match bound.reaches(&user, &groups) {
            None => continue,
            Some(Reach::Everybody) if bound.is_of_the_cluster() => continue,
            Some(_) => {}
        }
        let RoleRef { kind, name, .. } = &bound.role;
        if kind == "Role" && name == CONTROL_ROLE {
            is_bound = true;
            continue;
        }
        let found = match given(launcher, client, namespace, &bound.role).await? {
            Seen::Here(rules) => rules,
            // A binding to a role that is not there gives nothing.
            Seen::Absent => continue,
            Seen::Refused => {
                out.not_permitted(
                    format!(
                        "not verified: {} gives the Studio {name}, which it may not read",
                        bound.name
                    ),
                    by_hand,
                );
                continue;
            }
        };
        let (what, wanted) = if kind == "ClusterRole" && name == READBACK_ROLE {
            (
                format!("the ClusterRole {name}"),
                rights(&READBACK, namespace),
            )
        } else {
            let mut held = flat(found.as_deref().unwrap_or_default());
            // What an operator may add, whatever the name of its role is.
            let may = rights(&STORAGE_READBACK, namespace);
            held.retain(|right| may.contains(right));
            (
                format!("{}, by which the Studio has {name},", bound.name),
                held,
            )
        };
        compare(&what, found, &wanted, out);
    }
    if is_bound {
        out.ok(format!("it is bound to the Studio, {shown}"));
    } else {
        out.problem(
            format!("the Role {CONTROL_ROLE} is not bound to the Studio, {shown} ({code})"),
            REPAIR,
        );
    }
    Ok(())
}

async fn given(
    launcher: &KubernetesLauncher,
    client: &kube::Client,
    namespace: &str,
    role: &RoleRef,
) -> Result<Seen<Option<Vec<PolicyRule>>>> {
    Ok(if role.kind == "Role" {
        let api: Api<Role> = Api::namespaced(client.clone(), namespace);
        match ask(launcher, api.get(&role.name)).await? {
            Seen::Here(role) => Seen::Here(role.rules),
            Seen::Absent => Seen::Absent,
            Seen::Refused => Seen::Refused,
        }
    } else {
        let api: Api<ClusterRole> = Api::all(client.clone());
        match ask(launcher, api.get(&role.name)).await? {
            Seen::Here(role) => Seen::Here(role.rules),
            Seen::Absent => Seen::Absent,
            Seen::Refused => Seen::Refused,
        }
    })
}

/// The table as single rights.
fn rights(table: &[Rule], namespace: &str) -> BTreeSet<Right> {
    let of = |rule: &Rule| {
        let name = match rule.which {
            Which::All => None,
            Which::Named(name) => Some(name.to_owned()),
            Which::ItsNamespace => Some(namespace.to_owned()),
        };
        let (group, resource) = (rule.group.to_owned(), rule.resource.to_owned());
        let verbs = rule.verbs.iter();
        let one = move |verb: &&str| Right {
            group: group.clone(),
            resource: resource.clone(),
            verb: (*verb).to_owned(),
            name: name.clone(),
        };
        verbs.map(one).collect::<Vec<_>>()
    };
    table.iter().flat_map(of).collect()
}

/// The rules of a role as single rights. A `*` stays one, and is more than
/// any table says.
fn flat(rules: &[PolicyRule]) -> BTreeSet<Right> {
    let mut out = BTreeSet::new();
    for rule in rules {
        let names = rule.resource_names.as_deref().unwrap_or_default();
        let names: Vec<Option<&String>> = if names.is_empty() {
            vec![None]
        } else {
            names.iter().map(Some).collect()
        };
        for verb in &rule.verbs {
            for path in rule.non_resource_urls.iter().flatten() {
                out.insert(Right {
                    group: String::new(),
                    resource: path.clone(),
                    verb: verb.clone(),
                    name: None,
                });
            }
            for group in rule.api_groups.iter().flatten() {
                for resource in rule.resources.iter().flatten() {
                    out.extend(names.iter().map(|name| Right {
                        group: group.clone(),
                        resource: resource.clone(),
                        verb: verb.clone(),
                        name: name.cloned(),
                    }));
                }
            }
        }
    }
    out
}

fn compare(
    what: &str,
    found: Option<Vec<PolicyRule>>,
    wanted: &BTreeSet<Right>,
    out: &mut Findings,
) {
    let found = flat(found.as_deref().unwrap_or_default());
    let code = ErrorCode::KubernetesRoleInsufficient;
    let list = |rights: Vec<&Right>| {
        let texts: Vec<String> = rights.iter().map(|r| r.text()).collect();
        texts.join(", ")
    };
    let missing: Vec<_> = wanted.difference(&found).collect();
    let more: Vec<_> = found.difference(wanted).collect();
    if missing.is_empty() && more.is_empty() {
        out.ok(format!("{what} holds exactly the rights that it should"));
    }
    if !missing.is_empty() {
        out.problem(format!("{what} lacks {} ({code})", list(missing)), REPAIR);
    }
    if !more.is_empty() {
        out.problem(
            format!("{what} holds more than it should: {} ({code})", list(more)),
            TAKE,
        );
    }
}
