//! `[auth]`, the tables of the sign-in methods and `[[identity.mapping]]`
//! (part 10).

use super::ldap::{Ldap, ldap};
use super::reader::Document;
use crate::error::ErrorCode;
use crate::identity::SignInMethod;
use crate::names;
use crate::units::Duration;
use std::collections::HashSet;
use std::path::PathBuf;

/// `[auth]` with the tables of the listed methods.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Auth {
    /// The methods that are on, each once.
    pub methods: Vec<SignInMethod>,
    /// `[auth.oidc]`, where `oidc` is listed.
    pub oidc: Option<Oidc>,
    /// `[auth.pam]`, where `pam` is listed.
    pub pam: Option<External>,
    /// How long the server waits for an answer of the PAM broker
    /// (`auth.pam.broker_timeout`). The check of an account at a start needs
    /// it too, so it is there whether `pam` is listed or not.
    pub broker_timeout: Duration,
    /// `[auth.header]`, where `header` is listed.
    pub header: Option<ProxyHeader>,
    /// `[auth.ldap]`, where `ldap` is listed.
    pub ldap: Option<Ldap>,
    pub session_idle: Duration,
    pub session_max: Duration,
    pub token_default_life: Duration,
    pub token_max_life: Duration,
    pub max_tokens_per_user: u32,
    pub device_flow: bool,
    pub device_max_pending: u32,
    pub throttle_free_failures: u32,
    pub throttle_max_delay: Duration,
    pub throttle_address_failures: u32,
    pub min_password_length: u32,
    pub hash_slots: u32,
    /// Whether a local user name is also a host account name.
    pub login_name_is_account: bool,
}

/// What every method but `local` has: who may come in, and as what.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct External {
    /// Whether an administrator makes every user first.
    pub preregistered: bool,
    /// The groups that may sign in. None means everybody.
    pub allow_groups: Vec<String>,
    /// The groups whose people are administrators (`group_map`).
    pub administrator_groups: Vec<String>,
    /// Where the name of the host account comes from without a mapping entry.
    pub posix_name_from: NameFrom,
}

/// Where the name of a host account comes from (SIGN-13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameFrom {
    /// From a mapping entry alone.
    Mapping,
    /// From the claim or the header of this name.
    Attribute(String),
    /// The name that the person signs in with.
    LoginName,
}

/// `[auth.oidc]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Oidc {
    pub people: External,
    pub mode: OidcMode,
    pub client_id: String,
    pub client_secret_file: PathBuf,
    pub scopes: Vec<String>,
    pub groups_claim: String,
    pub uid_claim: Option<String>,
    pub gid_claim: Option<String>,
    pub http_timeout: Duration,
}

/// The two kinds of a provider.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum OidcMode {
    /// It issues an ID token.
    Oidc { issuer: String },
    /// It issues none, and is asked who signed in.
    Oauth2 {
        authorization_url: String,
        token_url: String,
        userinfo_url: String,
        subject_field: String,
    },
}

impl Oidc {
    /// Whether the provider can say when a person signed in there. Only an ID
    /// token says it.
    #[must_use]
    pub const fn says_when(&self) -> bool {
        matches!(self.mode, OidcMode::Oidc { .. })
    }
}

/// `[auth.header]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct ProxyHeader {
    pub people: External,
    pub user_header: String,
    pub groups_header: String,
    pub groups_separator: String,
    pub proxy_secret_file: PathBuf,
    pub sign_out_url: Option<String>,
}

impl ProxyHeader {
    /// The headers that say who somebody is.
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        let mut names = vec![self.user_header.as_str(), self.groups_header.as_str()];
        if let NameFrom::Attribute(name) = &self.people.posix_name_from {
            names.push(name);
        }
        names
    }
}

/// One entry of `[[identity.mapping]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Mapping {
    pub method: SignInMethod,
    pub subject: String,
    pub account: String,
}

/// The methods of this build. `saml` is not among them: see [`NO_SAML`].
const METHODS: [&str; 5] = ["local", "oidc", "pam", "header", "ldap"];

/// Why `saml` is refused. The release of its library that DL-059 names accepts
/// a subject that the provider did not sign, and a repaired release needs a
/// decision first (experiments/X-25).
const NO_SAML: &str = "names \"saml\", which this version does not have: the release of its library that was chosen takes forged answers, and no other is chosen yet. Put an OpenID Connect broker in front of the provider and use \"oidc\"";

/// Names of claims and attributes that a person can change or that several
/// share. No host account is ever found by one (DL-070).
pub(super) const NEVER_A_NAME: [&str; 14] = [
    "cn",
    "display_name",
    "displayname",
    "e-mail",
    "email",
    "family_name",
    "given_name",
    "givenname",
    "mail",
    "name",
    "nickname",
    "preferred_username",
    "sn",
    "surname",
];

impl Auth {
    /// Whether a method is on.
    #[must_use]
    pub fn lists(&self, method: SignInMethod) -> bool {
        self.methods.contains(&method)
    }

    /// The rules of a listed method that is not `local`.
    #[must_use]
    pub fn external(&self, method: SignInMethod) -> Option<&External> {
        match method {
            SignInMethod::Oidc => self.oidc.as_ref().map(|o| &o.people),
            SignInMethod::Header => self.header.as_ref().map(|h| &h.people),
            SignInMethod::Pam => self.pam.as_ref(),
            SignInMethod::Ldap => self.ldap.as_ref().map(|l| &l.people),
            _ => None,
        }
    }

    /// Whether a listed method gives the administrator role to a group. The
    /// rule for the last administrator counts that as a way (SIGN-15).
    #[must_use]
    pub fn maps_administrators(&self) -> bool {
        self.methods
            .iter()
            .filter_map(|m| self.external(*m))
            .any(|people| !people.administrator_groups.is_empty())
    }
}

impl SignInMethod {
    /// Whether the text can be an account key of this method (SIGN-13).
    #[must_use]
    pub fn is_account_key(self, text: &str) -> bool {
        match self {
            Self::Ldap => super::ldap::is_account_key(text),
            Self::Pam => text.split_once('|').is_some_and(|(uid, name)| {
                // As it is written from the number, so without a zero before.
                let is_uid = |n: u32| n.to_string() == uid;
                uid.parse().is_ok_and(is_uid) && !name.is_empty()
            }),
            Self::Oidc | Self::Saml => text
                .split_once('|')
                .is_some_and(|(first, second)| !first.is_empty() && !second.is_empty()),
            Self::Local | Self::Header => !text.is_empty(),
        }
    }
}

/// Judges the name of a sign-in method.
fn judge(d: &mut Document<'_>, path: &str, word: &str) {
    if word == "saml" {
        d.wrong(path, NO_SAML);
    } else if !METHODS.contains(&word) {
        let all = METHODS.map(|name| format!("\"{name}\""));
        d.wrong(path, &format!("takes {}", all.join(", ")));
    }
}

fn method(word: &str) -> Option<SignInMethod> {
    use SignInMethod::{Header, Ldap, Local, Oidc, Pam, Saml};
    [Local, Oidc, Pam, Saml, Header, Ldap]
        .into_iter()
        .find(|m| m.as_str() == word)
}

fn listed(d: &Document<'_>) -> Vec<SignInMethod> {
    d.texts("auth.methods")
        .iter()
        .filter_map(|word| method(word))
        .collect()
}

/// The rules of a method. `attribute` is the key that names the claim or the
/// header with the host account name, and "" for a method that has none.
pub(super) fn external(d: &mut Document<'_>, table: &str, attribute: &str) -> External {
    let at = |key: &str| format!("{table}.{key}");
    let mut administrator_groups = Vec::new();
    let map = at("group_map");
    for n in 1..=d.count(&map) {
        let entry = format!("{map}[{n}]");
        d.require(&format!("{map}[]"), &entry);
        let role = format!("{entry}.role");
        if !matches!(d.text(&role).as_str(), "" | "administrator") {
            d.wrong(&role, "has to be \"administrator\"");
        }
        administrator_groups.push(d.text(&format!("{entry}.group")));
    }
    let attribute = at(attribute);
    let named = d.opt_text(&attribute);
    if let Some(name) = &named
        && NEVER_A_NAME.contains(&name.to_ascii_lowercase().as_str())
    {
        d.wrong(
            &attribute,
            "names a claim that no host account is found by; use one that people cannot change, or [[identity.mapping]]",
        );
    }
    let posix_name_from = match d.text(&at("posix_name_from")).as_str() {
        "attribute" => {
            if named.is_none() {
                needs(d, &attribute);
            }
            NameFrom::Attribute(named.unwrap_or_default())
        }
        "login_name" => NameFrom::LoginName,
        _ => NameFrom::Mapping,
    };
    External {
        preregistered: d.text(&at("provision")) == "preregistered",
        allow_groups: d.texts(&at("allow_groups")),
        administrator_groups,
        posix_name_from,
    }
}

/// Records a key that a listed method requires and the file lacks.
pub(super) fn needs(d: &mut Document<'_>, path: &str) {
    if !d.is_set(path) {
        d.refuse(ErrorCode::ConfigMissingKey, path, "is missing");
    }
}

fn oidc(d: &mut Document<'_>) -> Oidc {
    let mode = if d.text("auth.oidc.mode") == "oauth2" {
        let mut url = |key: &str| {
            let path = format!("auth.oidc.{key}");
            needs(d, &path);
            d.text(&path)
        };
        OidcMode::Oauth2 {
            authorization_url: url("authorization_url"),
            token_url: url("token_url"),
            userinfo_url: url("userinfo_url"),
            subject_field: d.text("auth.oidc.subject_field"),
        }
    } else {
        needs(d, "auth.oidc.issuer");
        OidcMode::Oidc {
            issuer: d.text("auth.oidc.issuer"),
        }
    };
    needs(d, "auth.oidc.client_id");
    needs(d, "auth.oidc.client_secret_file");
    Oidc {
        people: external(d, "auth.oidc", "posix_name_claim"),
        mode,
        client_id: d.text("auth.oidc.client_id"),
        client_secret_file: d.path("auth.oidc.client_secret_file"),
        scopes: d.texts("auth.oidc.scopes"),
        groups_claim: d.text("auth.oidc.groups_claim"),
        uid_claim: d.opt_text("auth.oidc.uid_claim"),
        gid_claim: d.opt_text("auth.oidc.gid_claim"),
        http_timeout: d.span("auth.oidc.http_timeout"),
    }
}

/// Whether the text can be the name of a header.
fn is_header_name(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn header(d: &mut Document<'_>) -> ProxyHeader {
    let (user, groups) = ("auth.header.user_header", "auth.header.groups_header");
    let mut taken = vec![names::PROXY_SECRET_HEADER.to_ascii_lowercase()];
    for path in [user, groups] {
        let name = d.text(path).to_ascii_lowercase();
        if !is_header_name(&name) {
            d.wrong(path, "is not the name of a header");
        } else if taken.contains(&name) {
            d.wrong(path, "is the name of another header of the proxy too");
        }
        taken.push(name);
    }
    if d.texts("server.trusted_proxies").is_empty() {
        d.wrong(
            "server.trusted_proxies",
            "is empty, and the method \"header\" believes a trusted proxy only",
        );
    }
    let separator = "auth.header.groups_separator";
    if !d
        .text(separator)
        .bytes()
        .all(|b| (b' '..=b'~').contains(&b))
    {
        d.wrong(separator, "takes printable ASCII only");
    }
    let name_header = "auth.header.posix_name_header";
    if d.opt_text(name_header).is_some_and(|n| !is_header_name(&n)) {
        d.wrong(name_header, "is not the name of a header");
    }
    needs(d, "auth.header.proxy_secret_file");
    ProxyHeader {
        people: external(d, "auth.header", "posix_name_header"),
        user_header: d.text(user),
        groups_header: d.text(groups),
        groups_separator: d.text(separator),
        proxy_secret_file: d.path("auth.header.proxy_secret_file"),
        sign_out_url: d.opt_text("auth.header.sign_out_url"),
    }
}

pub(super) fn auth(d: &mut Document<'_>) -> Auth {
    let methods = d.texts("auth.methods");
    for method in &methods {
        judge(d, "auth.methods", method);
    }
    let unique: HashSet<_> = methods.iter().collect();
    if methods.is_empty() || unique.len() != methods.len() {
        d.wrong("auth.methods", "names at least one method, and each once");
    }
    let methods = listed(d);
    if methods.contains(&SignInMethod::Header) && methods.len() > 1 {
        // A second method would give one person two identities (DL-072).
        d.wrong("auth.methods", "lists \"header\" beside another method");
    }
    // The table of a method that is off has the right keys, and no more is
    // asked of it. That of a refused method is off too.
    for word in METHODS.into_iter().chain(["saml"]) {
        let on = word != "saml" && methods.iter().any(|m| m.as_str() == word);
        if word != "local" && !on {
            let used = ["auth.pam.broker_timeout"];
            d.ignore_values(&format!("auth.{word}."), &used);
        }
    }
    let auth = Auth {
        oidc: methods.contains(&SignInMethod::Oidc).then(|| oidc(d)),
        // The name of the account comes with the sign-in itself.
        pam: methods
            .contains(&SignInMethod::Pam)
            .then(|| external(d, "auth.pam", "")),
        broker_timeout: d.span("auth.pam.broker_timeout"),
        header: methods.contains(&SignInMethod::Header).then(|| header(d)),
        ldap: methods.contains(&SignInMethod::Ldap).then(|| ldap(d)),
        methods,
        session_idle: d.span("auth.session_idle"),
        session_max: d.span("auth.session_max"),
        token_default_life: d.span("auth.token_default_life"),
        token_max_life: d.span("auth.token_max_life"),
        max_tokens_per_user: d.number("auth.max_tokens_per_user"),
        device_flow: d.flag("auth.device_flow"),
        device_max_pending: d.number("auth.device_max_pending"),
        throttle_free_failures: d.number("auth.throttle_free_failures"),
        throttle_max_delay: d.span("auth.throttle_max_delay"),
        throttle_address_failures: d.number("auth.throttle_address_failures"),
        min_password_length: d.number("auth.local.min_password_length"),
        hash_slots: d.number("auth.local.hash_slots"),
        login_name_is_account: d.text("auth.local.posix_name_from") == "login_name",
    };
    if auth.session_idle.millis() > auth.session_max.millis() {
        d.wrong("auth.session_idle", "is above auth.session_max");
    }
    if auth.token_default_life.millis() > auth.token_max_life.millis() {
        d.wrong("auth.token_default_life", "is above auth.token_max_life");
    }
    auth
}

pub(super) fn mapping(d: &mut Document<'_>) -> Vec<Mapping> {
    let methods = listed(d);
    let mut mapping = Vec::new();
    let mut seen = HashSet::new();
    for n in 1..=d.count("identity.mapping") {
        let entry = format!("identity.mapping[{n}]");
        d.require("identity.mapping[]", &entry);
        let path = format!("{entry}.method");
        let word = d.text(&path);
        let found = method(&word);
        match found {
            Some(SignInMethod::Pam) => d.wrong(
                &path,
                "cannot be \"pam\": a host account has its own name through PAM",
            ),
            Some(SignInMethod::Saml) => judge(d, &path, &word),
            Some(method) if !methods.contains(&method) => {
                d.wrong(&path, "names a method that auth.methods does not list");
            }
            None if !word.is_empty() => judge(d, &path, &word),
            _ => {}
        }
        let (subject, account) = (
            d.text(&format!("{entry}.subject")),
            d.text(&format!("{entry}.account")),
        );
        if !account.is_empty() && !names::is_account_name(&account) {
            d.wrong(&format!("{entry}.account"), "is not the name of an account");
        }
        let Some(method) = found.filter(|m| *m != SignInMethod::Pam && !subject.is_empty()) else {
            continue;
        };
        if !method.is_account_key(&subject) {
            d.wrong(
                &format!("{entry}.subject"),
                match method {
                    SignInMethod::Ldap => "has to be the host name of auth.ldap.url in lower case, \"|\" and lower-case hexadecimal",
                    _ => "has to be the two parts of the account key with \"|\" between them",
                },
            );
        }
        if !seen.insert((method, subject.clone())) {
            // Which of the two is meant is not for the Studio to choose.
            d.refuse(
                ErrorCode::IdentityMappingConflict,
                &format!("{entry}.subject"),
                "is mapped twice",
            );
        }
        mapping.push(Mapping {
            method,
            subject,
            account,
        });
    }
    mapping
}
