//! `[auth.ldap]`: the sign-in with a password that a directory judges
//! (SIGN-07).

use super::reader::Document;
use super::sign_in::{External, NEVER_A_NAME, external, needs};
use crate::error::ErrorCode;
use crate::units::Duration;
use std::path::PathBuf;

/// `[auth.ldap]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Ldap {
    pub people: External,
    /// The server, in lower case. It is the first part of an account key.
    pub host: String,
    pub port: u16,
    pub protection: Protection,
    /// `allow_insecure_ldap`. The operator is told while it is on.
    pub allow_insecure: bool,
    /// With it the authorities of the host do not count.
    pub ca_cert: Option<PathBuf>,
    pub mode: LdapMode,
    /// The attribute whose value is the second part of an account key.
    pub subject_attribute: String,
    pub posix_name_attribute: String,
    pub uid_attribute: Option<String>,
    pub gid_attribute: Option<String>,
    /// Where the groups are looked for, or `None` where the entry of a person
    /// lists them.
    pub group_search: Option<LdapSearch>,
    pub timeout: Duration,
    pub page_size: u32,
}

/// What protects a connection to the directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// TLS from the first byte.
    Tls,
    /// TLS that is asked for before anything else.
    StartTls,
    /// Nothing, for development.
    None,
}

/// How the entry of a person is found.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum LdapMode {
    /// A service account looks for it.
    Search {
        bind_dn: String,
        bind_password_file: PathBuf,
        user: LdapSearch,
    },
    /// Its distinguished name follows from the name of the person.
    Template { user_dn: String },
}

/// A search below a base.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct LdapSearch {
    pub base: String,
    pub filter: String,
}

/// What stands for the name of a person in a filter and in a template.
pub const USERNAME: &str = "{username}";
/// The matching rule with which Active Directory follows nested groups.
const NESTED: &str = "1.2.840.113556.1.4.1941";
/// Attributes that are no account key, beside [`NEVER_A_NAME`]. A key that is
/// given to another person makes them the user of the one before.
const NEVER_A_KEY: [&str; 15] = [
    // Where the entry stands in the directory: a move changes it.
    "dn",
    "distinguishedname",
    "entrydn",
    // Names and numbers that are given out again.
    "uid",
    "userid",
    "samaccountname",
    "userprincipalname",
    "mailnickname",
    "krbprincipalname",
    "krbcanonicalname",
    "uidnumber",
    "gidnumber",
    // What several people have.
    "memberof",
    "ismemberof",
    "objectclass",
];
/// The most bytes of the value in an account key.
pub const MAX_LDAP_SUBJECT: usize = 255;

pub(super) fn ldap(d: &mut Document<'_>) -> Ldap {
    let (host, port, protection) = server(d);
    let mode = if d.text("auth.ldap.mode") == "template" {
        LdapMode::Template {
            user_dn: with_username(d, "auth.ldap.user_dn_template"),
        }
    } else {
        for key in ["bind_dn", "bind_password_file", "user_base"] {
            needs(d, &format!("auth.ldap.{key}"));
        }
        LdapMode::Search {
            bind_dn: d.text("auth.ldap.bind_dn"),
            bind_password_file: d.path("auth.ldap.bind_password_file"),
            user: LdapSearch {
                base: d.text("auth.ldap.user_base"),
                filter: with_username(d, "auth.ldap.user_filter"),
            },
        }
    };
    let group_search = group_search(d);
    let subject = "auth.ldap.subject_attribute";
    let name = d.text(subject).to_ascii_lowercase();
    // A password would stand in the store and in events.
    let is_secret = name.contains("password") || name.contains("pwd");
    if NEVER_A_NAME.contains(&name.as_str())
        || NEVER_A_KEY.contains(&name.as_str())
        || is_secret
        || is_typed(&mode, &name)
    {
        d.wrong(
            subject,
            "names an attribute that can change, that several people share or that people sign in with; use entryUUID or objectGUID",
        );
    }
    let mut attribute = |key: &str| {
        let path = format!("auth.ldap.{key}");
        let name = d.opt_text(&path);
        // Another text could ask the directory for every attribute.
        let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.');
        if name.as_ref().is_some_and(|name| !name.chars().all(is_name)) {
            d.wrong(&path, "is not the name of an attribute");
        }
        name
    };
    let subject_attribute = attribute("subject_attribute").unwrap_or_default();
    let posix_name_attribute = attribute("posix_name_attribute").unwrap_or_default();
    let uid_attribute = attribute("uid_number_attribute");
    let gid_attribute = attribute("gid_number_attribute");
    Ldap {
        people: external(d, "auth.ldap", "posix_name_attribute"),
        host,
        port,
        protection,
        allow_insecure: d.flag("auth.ldap.allow_insecure_ldap"),
        ca_cert: d.opt_path("auth.ldap.ca_cert"),
        mode,
        subject_attribute,
        posix_name_attribute,
        uid_attribute,
        gid_attribute,
        group_search,
        timeout: d.span("auth.ldap.timeout"),
        page_size: d.number("auth.ldap.page_size"),
    }
}

/// Whether the name that a person types is looked for in this attribute.
fn is_typed(mode: &LdapMode, attribute: &str) -> bool {
    let (LdapMode::Search {
        user: LdapSearch { filter: text, .. },
        ..
    }
    | LdapMode::Template { user_dn: text }) = mode;
    let typed = format!("{attribute}={USERNAME}");
    text.to_ascii_lowercase()
        .split(['(', ',', '+'])
        .any(|part| part.trim_start().starts_with(&typed))
}

fn server(d: &mut Document<'_>) -> (String, u16, Protection) {
    let path = "auth.ldap.url";
    needs(d, path);
    let url = d.text(path);
    let protection = if url.starts_with("ldaps://") {
        Protection::Tls
    } else if d.flag("auth.ldap.starttls") {
        Protection::StartTls
    } else {
        Protection::None
    };
    let Some((host, port)) = address(&url) else {
        if d.is_set(path) {
            d.wrong(
                path,
                "has to be ldaps:// or ldap:// with a host name and, where it is not the usual one, a port",
            );
        }
        return (String::new(), 0, protection);
    };
    if protection == Protection::None && !d.flag("auth.ldap.allow_insecure_ldap") {
        d.wrong(
            path,
            "has no protection: use ldaps://, or auth.ldap.starttls = true",
        );
    }
    (host, port, protection)
}

/// The host and the port of a URL of a directory. An IPv6 address is not
/// taken, because the library cannot compare a certificate with one.
fn address(url: &str) -> Option<(String, u16)> {
    let (rest, usual) = match url.strip_prefix("ldaps://") {
        Some(rest) => (rest, 636),
        None => (url.strip_prefix("ldap://")?, 389),
    };
    let (host, port) = match rest.split_once(':') {
        Some((host, port)) => (host, port.parse().ok().filter(|port| *port != 0)?),
        None => (rest, usual),
    };
    let host = host.to_ascii_lowercase();
    is_host(&host).then_some((host, port))
}

/// Whether the text is a host as an account key has it: a name in lower case
/// or an IPv4 address.
fn is_host(text: &str) -> bool {
    let is_part = |b: u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-');
    text.split('.')
        .all(|label| !label.is_empty() && label.bytes().all(is_part))
}

/// Whether the text is an account key that a sign-in can make: the server,
/// `|` and the bytes of the attribute in hexadecimal (SIGN-07, SIGN-13).
pub(super) fn is_account_key(text: &str) -> bool {
    text.split_once('|').is_some_and(|(server, value)| {
        let is_hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
        is_host(server)
            && (2..=2 * MAX_LDAP_SUBJECT).contains(&value.len())
            && value.len().is_multiple_of(2)
            && value.bytes().all(is_hex)
    })
}

/// A required text that the name of the person goes into.
fn with_username(d: &mut Document<'_>, path: &str) -> String {
    needs(d, path);
    let text = d.text(path);
    if d.is_set(path) && !text.contains(USERNAME) {
        d.wrong(path, "has to hold {username}");
    }
    text
}

fn group_search(d: &mut Document<'_>) -> Option<LdapSearch> {
    let nested = "auth.ldap.nested_groups";
    if d.text("auth.ldap.groups_from") != "search" {
        if d.flag(nested) {
            d.wrong(nested, "needs auth.ldap.groups_from = \"search\"");
        }
        return None;
    }
    let (base, filter) = ("auth.ldap.group_base", "auth.ldap.group_filter");
    needs(d, base);
    needs(d, filter);
    let search = LdapSearch {
        base: d.text(base),
        filter: d.text(filter),
    };
    if d.is_set(filter) && d.flag(nested) != search.filter.contains(NESTED) {
        d.refuse(
            ErrorCode::ConfigBadValue,
            nested,
            &format!("has to be true exactly where auth.ldap.group_filter holds the rule {NESTED}"),
        );
    }
    Some(search)
}

#[cfg(test)]
mod tests {
    use super::super::{Config, NameFrom};
    use super::*;
    use crate::identity::SignInMethod;
    use std::path::Path;

    const SEARCH: &str = "[server]\nhost = \"studio.example.com\"\n\
        [content]\ndomain = \"content.example.org\"\n[auth]\nmethods = [\"ldap\"]\n[auth.ldap]\n\
        url = \"ldaps://ldap.example.com\"\nbind_dn = \"cn=studio,dc=test\"\n\
        bind_password_file = \"/etc/s\"\nuser_base = \"ou=people,dc=test\"\n\
        user_filter = \"(uid={username})\"\n";

    fn read(more: &str) -> Ldap {
        let config = Config::parse(&format!("{SEARCH}{more}"));
        config.unwrap().auth.ldap.unwrap()
    }

    /// The code and the key of each mistake of a file.
    fn wrong(text: &str) -> Vec<(ErrorCode, String)> {
        let errors = Config::parse(text).expect_err(text);
        let key = |e: &crate::error::Error| e.detail["key"].as_str().unwrap().to_owned();
        errors.iter().map(|e| (e.code, key(e))).collect()
    }

    fn one(more: &str, key: &str) {
        let expected = vec![(ErrorCode::ConfigBadValue, format!("auth.ldap.{key}"))];
        assert_eq!(wrong(&format!("{SEARCH}{more}")), expected, "{more}");
    }

    #[test]
    fn a_directory_is_read_with_its_defaults() {
        let ldap = read("");
        assert_eq!(
            (ldap.host.as_str(), ldap.port, ldap.protection),
            ("ldap.example.com", 636, Protection::Tls)
        );
        assert_eq!(ldap.subject_attribute, "entryUUID");
        assert_eq!(ldap.posix_name_attribute, "uid");
        assert_eq!(
            ldap.people.posix_name_from,
            NameFrom::Attribute("uid".into())
        );
        assert!(!ldap.people.preregistered && ldap.group_search.is_none());
        assert_eq!((ldap.timeout, ldap.page_size), (Duration::secs(10), 500));
        let config = Config::parse(SEARCH).unwrap();
        assert!(config.auth.external(SignInMethod::Ldap).is_some());
        assert_eq!(
            config.secret_files(),
            [("auth.ldap.bind_password_file", Path::new("/etc/s"))]
        );
        assert!(config.warnings().is_empty());
    }

    #[test]
    fn the_address_of_a_directory_is_a_scheme_a_host_and_a_port() {
        for (url, expected) in [
            ("ldaps://Ldap.Example.com", ("ldap.example.com", 636)),
            ("ldaps://ldap.example.com:1636", ("ldap.example.com", 1636)),
            ("ldap://localhost", ("localhost", 389)),
            ("ldap://10.0.0.7:389", ("10.0.0.7", 389)),
        ] {
            let (host, port) = address(url).unwrap();
            assert_eq!((host.as_str(), port), expected, "{url}");
        }
        for url in [
            "https://ldap.example.com",
            "ldapi:///run/slapd",
            "LDAPS://ldap.example.com",
            "ldaps://",
            "ldaps://ldap.example.com/",
            "ldaps://ldap.example.com/dc=test",
            "ldaps://ldap.example.com?uid",
            "ldaps://who@ldap.example.com",
            "ldaps://ldap.example.com:",
            "ldaps://ldap.example.com:0",
            "ldaps://ldap.example.com:65536",
            "ldaps://[::1]:636",
            "ldaps://ldap..com",
        ] {
            assert_eq!(address(url), None, "{url}");
            let text = SEARCH.replace("ldaps://ldap.example.com", url);
            let expected = (ErrorCode::ConfigBadValue, "auth.ldap.url".to_owned());
            assert_eq!(wrong(&text), [expected], "{url}");
        }
    }

    /// A password crosses the network as it is only where the operator says
    /// so, and the operator is told at every start (INV-OPER-01).
    #[test]
    fn a_connection_without_protection_has_to_be_allowed() {
        let plain = SEARCH.replace("ldaps://", "ldap://");
        let parse = |more: &str| Config::parse(&format!("{plain}{more}")).unwrap();
        let of = |config: &Config| config.auth.ldap.as_ref().unwrap().protection;
        assert_eq!(of(&parse("")), Protection::StartTls);
        assert!(parse("").warnings().is_empty());
        let found = wrong(&format!("{plain}starttls = false\n"));
        assert_eq!(found, [(ErrorCode::ConfigBadValue, "auth.ldap.url".into())]);
        let allowed = parse("starttls = false\nallow_insecure_ldap = true\n");
        assert_eq!(of(&allowed), Protection::None);
        assert!(allowed.warnings()[0].starts_with("auth.ldap.allow_insecure_ldap"));
        // It turns nothing off that is on.
        let on = parse("allow_insecure_ldap = true\n");
        assert_eq!(of(&on), Protection::StartTls);
        assert_eq!(on.warnings().len(), 1);
    }

    #[test]
    fn each_mode_needs_its_keys() {
        let head = SEARCH.split("url =").next().unwrap();
        let missing: Vec<_> = wrong(head)
            .into_iter()
            .map(|(code, key)| {
                assert_eq!(code, ErrorCode::ConfigMissingKey);
                key.strip_prefix("auth.ldap.").unwrap().to_owned()
            })
            .collect();
        for key in [
            "url",
            "bind_dn",
            "bind_password_file",
            "user_base",
            "user_filter",
        ] {
            assert!(missing.iter().any(|m| m == key), "{key}: {missing:?}");
        }
        assert_eq!(missing.len(), 5);
        let template = format!("{head}url = \"ldaps://ldap.example.com\"\nmode = \"template\"\n");
        assert_eq!(
            wrong(&template),
            [(
                ErrorCode::ConfigMissingKey,
                "auth.ldap.user_dn_template".into()
            )]
        );
        let dn = "uid={username},ou=people,dc=test";
        let good = Config::parse(&format!("{template}user_dn_template = \"{dn}\"\n")).unwrap();
        assert!(good.secret_files().is_empty());
        let mode = good.auth.ldap.unwrap().mode;
        assert_eq!(mode, LdapMode::Template { user_dn: dn.into() });
        let without = format!("{template}user_dn_template = \"uid=ana,dc=test\"\n");
        assert_eq!(wrong(&without)[0].1, "auth.ldap.user_dn_template");
        let without = SEARCH.replace("{username}", "{user}");
        assert_eq!(wrong(&without)[0].1, "auth.ldap.user_filter");
    }

    #[test]
    fn nested_groups_agree_with_their_filter() {
        let search = "groups_from = \"search\"\ngroup_base = \"ou=groups,dc=test\"\n";
        let direct = format!("{search}group_filter = \"(member={{dn}})\"\n");
        let nested = format!("{search}group_filter = \"(member:{NESTED}:={{dn}})\"\n");
        assert_eq!(
            read(&direct).group_search,
            Some(LdapSearch {
                base: "ou=groups,dc=test".into(),
                filter: "(member={dn})".into(),
            })
        );
        assert!(
            read(&format!("{nested}nested_groups = true\n"))
                .group_search
                .is_some()
        );
        one(&nested, "nested_groups");
        one(&format!("{direct}nested_groups = true\n"), "nested_groups");
        one("nested_groups = true\n", "nested_groups");
        let found = wrong(&format!("{SEARCH}groups_from = \"search\"\n"));
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|f| f.0 == ErrorCode::ConfigMissingKey));
    }

    /// INV-IDEN-03 and DL-070.
    #[test]
    fn nobody_is_known_by_an_attribute_that_changes() {
        for name in [
            "mail",
            "CN",
            "distinguishedName",
            "entryDN",
            "uid",
            "userid",
            "sAMAccountName",
            "userPrincipalName",
            "krbPrincipalName",
            "uidNumber",
            "gidNumber",
            "memberOf",
            "objectClass",
            "userPassword",
            "unicodePwd",
            "*",
            "+",
            "a b",
        ] {
            one(
                &format!("subject_attribute = \"{name}\"\n"),
                "subject_attribute",
            );
        }
        // What a person types is no key, whatever its name is (SIGN-07).
        let typed = SEARCH.replace("(uid={username})", "(|(uid={username})(Badge={username}))");
        let found = wrong(&format!("{typed}subject_attribute = \"badge\"\n"));
        let expected = (
            ErrorCode::ConfigBadValue,
            "auth.ldap.subject_attribute".into(),
        );
        assert_eq!(found, [expected]);
        for name in [
            "entryUUID",
            "objectGUID",
            "nsUniqueId",
            "ipaUniqueID",
            "badge",
        ] {
            assert_eq!(
                read(&format!("subject_attribute = \"{name}\"\n")).subject_attribute,
                name
            );
        }
        for name in ["mail", "displayName", "*"] {
            one(
                &format!("posix_name_attribute = \"{name}\"\n"),
                "posix_name_attribute",
            );
        }
        one("posix_name_from = \"claim\"\n", "posix_name_from");
        for size in ["0", "10001"] {
            one(&format!("page_size = {size}\n"), "page_size");
        }
        // AT-AUTH-06-5: no key turns the check of the certificate off.
        let found = wrong(&format!("{SEARCH}verify_certificate = false\n"));
        assert_eq!(found[0].0, ErrorCode::ConfigUnknownKey);
    }

    /// SIGN-13: the second part of an account key is hexadecimal.
    #[test]
    fn an_account_key_is_the_server_and_hexadecimal_bytes() {
        let mapped = |subject: &str| {
            Config::parse(&format!(
                "{SEARCH}[[identity.mapping]]\nmethod = \"ldap\"\nsubject = \"{subject}\"\naccount = \"ana\"\n"
            ))
        };
        for subject in ["ldap.example.com|33663261", "10.0.0.7|33"] {
            assert!(mapped(subject).is_ok(), "{subject}");
        }
        let long = format!("ldap.example.com|{}", "33".repeat(256));
        for subject in [
            long.as_str(),
            "LDAP.example.com|3366",
            "ldap.example.com:636|3366",
            "ldaps://ldap.example.com|3366",
            "ldap example|3366",
            "ldap..com|3366",
            "ldap.example.com",
            "|3366",
            "ldap.example.com|",
            "ldap.example.com|336",
            "ldap.example.com|33AB",
            "ldap.example.com|ana1",
        ] {
            let errors = mapped(subject).expect_err(subject);
            assert_eq!(errors[0].detail["key"], "identity.mapping[1].subject");
        }
    }
}
