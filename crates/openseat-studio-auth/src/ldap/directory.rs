//! What the Studio asks a directory (SIGN-07): who has a name, whether a
//! password is theirs, and which groups they are in.

use super::connection::{Connection, Found};
use super::{roots, text};
use crate::external::read_secret;
use crate::provider::{Failed, kept, unusable};
use ldap3::{LdapResult, Scope, SearchEntry};
use openseat_studio_types::config::{
    Ldap, LdapMode, LdapSearch, MAX_LDAP_SUBJECT, Protection, USERNAME,
};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::identity::{ExternalIdentity, SignInMethod};
use openseat_studio_types::secret::Secret;
use std::collections::BTreeSet;
use std::sync::Arc;

/// The name with which the searches are tried.
const SOMEBODY: &str = "openseat-studio-check";
/// What the bind of a person gives for a name or a password that is wrong
/// (invalidCredentials).
const REFUSED: u32 = 49;
/// Two more that some servers give in place of it: to a name that nobody has
/// (noSuchObject) and to an entry without a password
/// (inappropriateAuthentication). Another answer to them would tell which
/// names exist (INV-AUTH-02).
const REFUSED_BY_SOME: [u32; 2] = [32, 48];

/// The directory of the configuration.
pub(crate) struct Directory {
    pub(super) config: Ldap,
    /// The password of the service account, in the mode that has one.
    password: Option<Secret>,
    /// How a certificate is checked, where the directory shows one.
    pub(super) tls: Option<Arc<rustls::ClientConfig>>,
}

/// The one entry that a name leads to, before its password is judged.
pub(crate) struct Candidate {
    /// The distinguished name.
    pub(crate) dn: String,
    /// The account key of the entry, where a search found it, for the event.
    pub(crate) account_key: Option<String>,
    /// What the service account read of it. In a template nobody has yet.
    entry: Option<SearchEntry>,
    /// That of the service account, or the one that the person binds on.
    connection: Connection,
}

fn wrong() -> Error {
    Error::of(ErrorCode::AuthInvalidCredentials)
}

impl Directory {
    /// Reads the files that the configuration names, and refuses a filter
    /// that is none.
    pub(crate) fn open(config: &Ldap) -> Result<Self> {
        let mut filters = vec![("auth.ldap.group_filter", config.group_search.as_ref())];
        let mut password = None;
        if let LdapMode::Search {
            bind_password_file,
            user,
            ..
        } = &config.mode
        {
            password = Some(read_secret(
                "auth.ldap.bind_password_file",
                bind_password_file,
            )?);
            filters.push(("auth.ldap.user_filter", Some(user)));
        }
        for (key, search) in filters {
            let filter = search.map(|s| text::filter(&s.filter, "a", "cn=a"));
            if filter.is_some_and(|filter| ldap3::parse_filter(filter).is_err()) {
                return Err(bad_value(key, "is not a filter of a search"));
            }
        }
        Ok(Self {
            config: config.clone(),
            password,
            tls: match (&config.ca_cert, config.protection) {
                (Some(file), _) => Some(roots::of_file(file)?),
                (None, Protection::None) => None,
                (None, _) => Some(roots::of_host()?),
            },
        })
    }

    /// Asks for all that a sign-in needs, short of a person. The searches are
    /// those of a sign-in, with a name that nobody has: a service account may
    /// have no right to read a base, and needs none.
    pub(crate) async fn probe(&self) -> std::result::Result<(), Failed> {
        let mut connection = Connection::open(self).await?;
        if let LdapMode::Search { user, .. } = &self.config.mode {
            self.enter_service(&mut connection).await?;
            let groups = self.config.group_search.as_ref();
            for (key, search) in [
                ("auth.ldap.user_base", Some(user)),
                ("auth.ldap.group_base", groups),
            ] {
                let Some(LdapSearch { base, filter }) = search else {
                    continue;
                };
                // Some servers refuse a `{dn}` that is none, and the base is one.
                let filter = text::filter(filter, SOMEBODY, base);
                let found = connection.search(base, Scope::Subtree, &filter, &["1.1"], 1);
                if let Err(mut failed) = found.await.and_then(Found::answered) {
                    failed.why = format!("the search below {key}: {}", failed.why);
                    return Err(failed);
                }
            }
        }
        connection.close().await;
        Ok(())
    }

    async fn enter_service(&self, connection: &mut Connection) -> std::result::Result<(), Failed> {
        let (LdapMode::Search { bind_dn, .. }, Some(password)) =
            (&self.config.mode, &self.password)
        else {
            return Ok(());
        };
        let answer = connection.bind(bind_dn, password).await?;
        if answer.rc != 0 {
            let why = format!("the directory gave the result {}", answer.rc);
            return Err(unusable("the bind of the service account", why));
        }
        Ok(())
    }

    /// Whose name this is: steps 4 to 6 of SIGN-07. A template says it without
    /// asking.
    pub(crate) async fn find(&self, name: &str) -> Result<Candidate> {
        let mut connection = Connection::open(self).await?;
        let user = match &self.config.mode {
            LdapMode::Search { user, .. } => user,
            LdapMode::Template { user_dn } => {
                return Ok(Candidate {
                    dn: text::fill(user_dn, &[(USERNAME, &text::escape_dn(name))]),
                    account_key: None,
                    entry: None,
                    connection,
                });
            }
        };
        self.enter_service(&mut connection).await?;
        let filter = text::filter(&user.filter, name, "");
        let attributes = self.attributes();
        // A second entry already says that the name is not of one person.
        let found = connection.search(&user.base, Scope::Subtree, &filter, &attributes, 2);
        // A person on another server counts as nobody (step 6).
        let mut found = found.await?.entries;
        let entry = found.pop();
        if !found.is_empty() {
            // The filter as it is configured: a person who is in a hurry
            // types a password into the field of the name.
            tracing::warn!(
                filter = user.filter,
                count = "2 or more",
                "a name fits several entries of the directory, so nobody signs in with it"
            );
        }
        let Some(entry) = entry.filter(|_| found.is_empty()) else {
            connection.close().await;
            return Err(wrong());
        };
        Ok(Candidate {
            dn: entry.dn.clone(),
            account_key: self.account_key(&entry).ok(),
            entry: Some(entry),
            connection,
        })
    }

    /// Whether the password is that of the candidate, and who they are: steps
    /// 7 to 10.
    pub(crate) async fn judge(
        &self,
        candidate: Candidate,
        name: &str,
        password: &Secret,
    ) -> Result<ExternalIdentity> {
        let Candidate {
            dn,
            entry,
            mut connection,
            ..
        } = candidate;
        let identity = match &entry {
            // The person binds on a connection of their own, so that their
            // rights do not limit what is read of them.
            Some(entry) => {
                let mut own = Connection::open(self).await?;
                let answer = own.bind(&dn, password).await?;
                own.close().await;
                match self.accepted(&answer) {
                    Ok(()) => self.identity(&mut connection, entry, name).await,
                    Err(error) => Err(error),
                }
            }
            None => self.by_template(&mut connection, &dn, name, password).await,
        };
        connection.close().await;
        identity
    }

    /// Without a service account the person reads their own entry.
    async fn by_template(
        &self,
        own: &mut Connection,
        dn: &str,
        name: &str,
        password: &Secret,
    ) -> Result<ExternalIdentity> {
        let answer = own.bind(dn, password).await?;
        self.accepted(&answer)?;
        let (any, attributes) = ("(objectClass=*)", self.attributes());
        let found = own.search(dn, Scope::Base, any, &attributes, 2).await?;
        match found.answered()?.pop() {
            Some(entry) => self.identity(own, &entry, name).await,
            None => Err(unmapped("a person may not read their own entry")),
        }
    }

    /// What the answer to the bind of a person says of them.
    fn accepted(&self, answer: &LdapResult) -> Result<()> {
        let refused = |code, message: &str| Err(Error::new(code, message));
        match (answer.rc, text::reason_of_active_directory(&answer.text)) {
            (0, _) => Ok(()),
            (REFUSED, Some("532" | "773")) => refused(
                ErrorCode::AuthPasswordExpired,
                "Your password has expired. Change it where your organisation keeps it, then sign in here.",
            ),
            (REFUSED, Some("533" | "701" | "775")) => refused(
                ErrorCode::IdentityAccountLocked,
                "Your account is locked, disabled or expired in the directory of your organisation.",
            ),
            (REFUSED, _) => Err(wrong()),
            (rc, _) if REFUSED_BY_SOME.contains(&rc) => Err(wrong()),
            (rc, _) => {
                let why = format!("the directory gave the result {rc}");
                Err(unusable("the bind of a person", why).into())
            }
        }
    }

    /// The attributes that are read of a person, and no others.
    fn attributes(&self) -> Vec<&str> {
        let config = &self.config;
        let mut names = vec![
            config.subject_attribute.as_str(),
            config.posix_name_attribute.as_str(),
        ];
        names.extend(config.uid_attribute.as_deref());
        names.extend(config.gid_attribute.as_deref());
        if config.group_search.is_none() {
            names.push(text::MEMBER_OF);
        }
        names
    }

    fn account_key(&self, entry: &SearchEntry) -> Result<String> {
        let name = &self.config.subject_attribute;
        match text::values(entry, name)[..] {
            [value] if (1..=MAX_LDAP_SUBJECT).contains(&value.len()) => {
                let hex: String = value.iter().map(|b| format!("{b:02x}")).collect();
                Ok(format!("{}|{hex}", self.config.host))
            }
            [] => Err(unmapped(
                "the entry has no attribute auth.ldap.subject_attribute, or it may not be read",
            )),
            _ => Err(unmapped(
                "the attribute auth.ldap.subject_attribute is empty, too long or there twice",
            )),
        }
    }

    /// Who the entry is, for the rest of the sign-in. `connection` may read
    /// the groups.
    async fn identity(
        &self,
        connection: &mut Connection,
        entry: &SearchEntry,
        typed: &str,
    ) -> Result<ExternalIdentity> {
        let config = &self.config;
        let one = |name: &str| match text::values(entry, name)[..] {
            [value] => std::str::from_utf8(value).ok(),
            _ => None,
        };
        let number = |name: &Option<String>| one(name.as_deref()?)?.parse().ok();
        let account_key = self.account_key(entry)?;
        let groups = match &config.group_search {
            None => text::groups_of_entry(entry).ok_or_else(|| {
                let why = "it is cut; use auth.ldap.groups_from = \"search\"";
                unusable("the list memberOf", why)
            })?,
            Some(search) => {
                let filter = text::filter(&search.filter, typed, &entry.dn);
                let found =
                    connection.search(&search.base, Scope::Subtree, &filter, &["cn"], usize::MAX);
                let found = found.await?.answered()?;
                found.iter().filter_map(text::group_of_entry).collect()
            }
        };
        let attribute = &config.posix_name_attribute;
        Ok(ExternalIdentity {
            method: SignInMethod::Ldap,
            account_key,
            groups: groups
                .into_iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            posix_names: kept(attribute, one(attribute))
                .into_iter()
                .chain(kept(USERNAME, Some(typed)))
                .collect(),
            proposed_uid: number(&config.uid_attribute),
            proposed_gid: number(&config.gid_attribute),
            // Who asks has the clock.
            auth_time: None,
        })
    }
}

/// A person whom the directory knows and the Studio cannot tell apart from
/// others. The cause is for the operator.
fn unmapped(why: &str) -> Error {
    tracing::warn!(why, "a person of the directory cannot be known again");
    Error::of(ErrorCode::IdentityUnmapped)
}

pub(super) fn bad_value(key: &str, what: &str) -> Error {
    Error::new(ErrorCode::ConfigBadValue, format!("{key} {what}.")).with("key", key)
}
