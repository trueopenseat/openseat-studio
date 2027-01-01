//! The texts of a directory: what the name of a person becomes in a filter
//! and in a distinguished name, and what an entry says.

use ldap3::SearchEntry;
use openseat_studio_types::config::USERNAME;

/// The attribute that lists the groups of an entry.
pub(super) const MEMBER_OF: &str = "memberOf";

/// Replaces each of these words. A value is put in as it is and is not
/// looked at again, so a person who types such a word changes nothing.
pub(super) fn fill(text: &str, values: &[(&str, &str)]) -> String {
    let mut done = String::new();
    let mut rest = text;
    while !rest.is_empty() {
        if let Some((word, value)) = values.iter().find(|(word, _)| rest.starts_with(word)) {
            done.push_str(value);
            rest = &rest[word.len()..];
        } else {
            let next = rest.chars().next().map_or(1, char::len_utf8);
            done.push_str(&rest[..next]);
            rest = &rest[next..];
        }
    }
    done
}

/// A filter with the name and the distinguished name of a person as values
/// (RFC 4515).
pub(super) fn filter(filter: &str, name: &str, dn: &str) -> String {
    let (name, dn) = (ldap3::ldap_escape(name), ldap3::ldap_escape(dn));
    fill(filter, &[(USERNAME, &name), ("{dn}", &dn)])
}

/// A value of a distinguished name (RFC 4514). The function of the library
/// writes the same in another form.
pub(super) fn escape_dn(value: &str) -> String {
    let last = value.len().saturating_sub(1);
    let mut done = String::with_capacity(value.len());
    for (at, c) in value.char_indices() {
        let special = matches!(c, '"' | '+' | ',' | ';' | '<' | '>' | '\\')
            || (at == 0 && matches!(c, ' ' | '#'))
            || (at == last && c == ' ');
        match c {
            '\0' => done.push_str("\\00"),
            _ if special => done.extend(['\\', c]),
            _ => done.push(c),
        }
    }
    done
}

/// The values of an attribute. Its name has no case.
pub(super) fn values<'a>(entry: &'a SearchEntry, name: &str) -> Vec<&'a [u8]> {
    let named = |key: &String| key.eq_ignore_ascii_case(name);
    let texts = entry.attrs.iter().filter(|(key, _)| named(key));
    let texts = texts.flat_map(|(_, all)| all.iter().map(String::as_bytes));
    let binary = entry.bin_attrs.iter().filter(|(key, _)| named(key));
    let binary = binary.flat_map(|(_, all)| all.iter().map(Vec::as_slice));
    texts.chain(binary).collect()
}

/// The groups that the entry of a person lists. `None` where Active Directory
/// gives only a part of a long list, under a name with a range.
pub(super) fn groups_of_entry(entry: &SearchEntry) -> Option<Vec<String>> {
    let cut = format!("{MEMBER_OF};range=").to_ascii_lowercase();
    if entry
        .attrs
        .keys()
        .any(|key| key.to_ascii_lowercase().starts_with(&cut))
    {
        return None;
    }
    let all = values(entry, MEMBER_OF);
    let names = all.iter().filter_map(|dn| std::str::from_utf8(dn).ok());
    Some(names.filter_map(group_of_dn).collect())
}

/// The name of a group that a search found. One with several names has none,
/// because nothing says which of them an access rule means.
pub(super) fn group_of_entry(entry: &SearchEntry) -> Option<String> {
    match values(entry, "cn")[..] {
        [name] => std::str::from_utf8(name).ok().and_then(usable),
        _ => {
            tracing::info!(dn = entry.dn, "a group without exactly one cn is left out");
            None
        }
    }
}

/// No database keeps U+0000 in a text for certain.
fn usable(name: &str) -> Option<String> {
    (!name.is_empty() && !name.contains('\0')).then(|| name.to_owned())
}

/// The name of a group from its distinguished name, which has to begin with one
/// `cn` and nothing beside it.
fn group_of_dn(dn: &str) -> Option<String> {
    let (kind, rest) = dn.split_once('=')?;
    // A value that begins with # is written as bytes of BER.
    if !kind.trim().eq_ignore_ascii_case("cn") || rest.starts_with('#') {
        return None;
    }
    let mut value = Vec::new();
    let mut bytes = rest.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b',' => break,
            b'+' => return None,
            b'\\' => {
                let first = bytes.next()?;
                value.push(match char::from(first).to_digit(16) {
                    Some(high) => {
                        let low = char::from(bytes.next()?).to_digit(16)?;
                        u8::try_from(high << 4 | low).ok()?
                    }
                    None => first,
                });
            }
            _ => value.push(byte),
        }
    }
    String::from_utf8(value).ok().as_deref().and_then(usable)
}

/// The number with which Active Directory says more about a refused bind, as
/// in "AcceptSecurityContext error, data 532, v4563".
pub(super) fn reason_of_active_directory(message: &str) -> Option<&str> {
    let (_, rest) = message.split_once("AcceptSecurityContext error, data ")?;
    rest.split(',').next()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(attributes: &[(&str, &[&str])]) -> SearchEntry {
        let texts = |all: &[&str]| all.iter().map(|v| (*v).to_owned()).collect();
        SearchEntry {
            dn: "uid=ana,dc=test".into(),
            attrs: attributes
                .iter()
                .map(|(name, all)| ((*name).to_owned(), texts(all)))
                .collect(),
            bin_attrs: [("objectGUID".to_owned(), vec![vec![0xff, 0x00]])].into(),
        }
    }

    #[test]
    fn a_name_is_a_value_in_a_filter() {
        let of = |name: &str| filter("(&(objectClass=person)(uid={username}))", name, "");
        assert_eq!(of("ana"), "(&(objectClass=person)(uid=ana))");
        assert_eq!(
            of("*)(uid=*"),
            r"(&(objectClass=person)(uid=\2a\29\28uid=\2a))"
        );
        assert_eq!(of("a\\b\0"), r"(&(objectClass=person)(uid=a\5cb\00))");
        assert_eq!(of("jos\u{e9}"), "(&(objectClass=person)(uid=jos\u{e9}))");
    }

    /// What a person typed is not looked at for another word.
    #[test]
    fn a_word_in_a_name_is_not_replaced() {
        let both = "(|(member={dn})(memberUid={username}))";
        assert_eq!(
            filter(both, "{dn}{username}", "cn=a(b),dc=test"),
            r"(|(member=cn=a\28b\29,dc=test)(memberUid={dn}{username}))"
        );
        assert_eq!(fill("é{username", &[(USERNAME, "x")]), "é{username");
    }

    #[test]
    fn a_name_is_a_value_in_a_distinguished_name() {
        for (name, expected) in [
            ("ana", "ana"),
            ("ana,ou=admins", r"ana\,ou=admins"),
            (" a b ", r"\ a b\ "),
            (" ", r"\ "),
            ("#a#", r"\#a#"),
            ("\"+,;<>\\", r#"\"\+\,\;\<\>\\"#),
            ("a\0", r"a\00"),
            ("é ", r"é\ "),
        ] {
            assert_eq!(escape_dn(name), expected, "{name:?}");
        }
    }

    #[test]
    fn a_group_is_named_by_the_first_part_when_that_is_a_cn() {
        for (dn, expected) in [
            ("cn=Data Team,ou=groups,dc=test", Some("Data Team")),
            ("CN=admins,DC=test", Some("admins")),
            (r"cn=a\, b\2C\C3\A9,dc=test", Some("a, b,é")),
            (r"cn=a\+b,dc=test", Some("a+b")),
            ("cn=alone", Some("alone")),
            ("ou=admins,dc=test", None),
            ("ou=x,cn=admins,dc=test", None),
            ("cn=a+ou=b,dc=test", None),
            ("cn=#0401 61,dc=test", None),
            ("cn=,dc=test", None),
            (r"cn=a\00,dc=test", None),
            (r"cn=a\", None),
            (r"cn=\ff,dc=test", None),
            ("admins", None),
        ] {
            assert_eq!(group_of_dn(dn).as_deref(), expected, "{dn}");
        }
    }

    #[test]
    fn an_attribute_has_no_case_and_may_be_binary() {
        let found = entry(&[
            ("UID", &["ana"]),
            ("memberof", &["cn=a,dc=test", "ou=b,dc=test"]),
        ]);
        assert_eq!(values(&found, "uid"), [b"ana"]);
        assert_eq!(values(&found, "ObjectGuid"), [[0xff, 0x00]]);
        assert!(values(&found, "mail").is_empty());
        assert_eq!(groups_of_entry(&found).unwrap(), ["a"]);
        assert_eq!(groups_of_entry(&entry(&[])).unwrap(), [""; 0]);
    }

    /// A list that is not whole must not stand for all groups.
    #[test]
    fn a_part_of_a_list_is_no_list() {
        let part = entry(&[
            ("memberOf", &[]),
            ("memberOf;range=0-1499", &["cn=a,dc=test"]),
        ]);
        assert_eq!(groups_of_entry(&part), None);
    }

    #[test]
    fn a_group_with_two_names_is_left_out() {
        assert_eq!(group_of_entry(&entry(&[("cn", &["a"])])).unwrap(), "a");
        assert_eq!(group_of_entry(&entry(&[("cn", &["a", "admins"])])), None);
        assert_eq!(group_of_entry(&entry(&[])), None);
    }

    /// The form of the message is from the documentation of others: no
    /// Active Directory was at hand.
    #[test]
    fn active_directory_says_why() {
        let text = "80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 532, v4563";
        assert_eq!(reason_of_active_directory(text), Some("532"));
        for text in ["", "data 532", "Invalid credentials"] {
            assert_eq!(reason_of_active_directory(text), None);
        }
    }
}
