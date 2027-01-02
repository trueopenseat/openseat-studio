//! The identities of sessions that do not run on this host (SIGN-12, SIGN-14,
//! KUBE-02): the uid that the Studio gives, the one that a sign-in gives, and
//! what an account of a directory is in a pod.

use super::{Accounts, pinned_event};
use crate::external::derived_name;
use openseat_studio_store::model::{Allocation, LoginIdentity};
use openseat_studio_types::audit::Outcome;
use openseat_studio_types::config::{Backend, Config};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{RequestId, UserId};
use openseat_studio_types::identity::{IdentitySource, LookupAnswer, PosixIdentity, SignInMethod};
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::kubernetes::pod;
use openseat_studio_types::launcher::{BackendKind, BoxFuture};
use openseat_studio_types::names;
use std::path::PathBuf;

/// The shell that every image with a shell has. Only the pod knows whether
/// its image has a better one.
const SHELL: &str = "/bin/sh";

/// Uids that no person of a directory has, as the helper refuses them on its
/// host (HLPR-03): those that systemd and the 16-bit systems use themselves,
/// and those above the range of a signed number.
const NOBODYS: [(u32, u32); 2] = [(61_184, 65_535), (2_147_483_648, u32::MAX)];

/// Reads the supplementary groups that the owner mapping of a cluster gives a
/// user. A provider says the uid and the gid of a person, and not their groups
/// as numbers.
pub trait MappedGroups: Send + Sync {
    /// Those of a user on a backend. No entry is `identity.mapping_conflict`.
    fn groups(&self, backend: String, owner: UserId) -> BoxFuture<'_, Result<Vec<u32>>>;
}

/// The method of a user whose sign-in says their uid and gid, because the
/// operator named the claims.
pub(super) fn gives_numbers(config: &Config, logins: &[LoginIdentity]) -> Option<SignInMethod> {
    let oidc = config.auth.oidc.as_ref()?;
    let named = oidc.uid_claim.is_some() || oidc.gid_claim.is_some();
    let has_it = logins.iter().any(|l| l.method == SignInMethod::Oidc);
    (named && has_it).then_some(SignInMethod::Oidc)
}

/// Where the ids of the sessions of a backend come from (DOM-04).
#[must_use]
pub const fn source_of(backend: &Backend) -> IdentitySource {
    match (backend.kind, backend.identity_mode) {
        (BackendKind::Systemd | BackendKind::Container, _) => IdentitySource::Host,
        (_, IdentityMode::Allocated) => IdentitySource::Allocated,
        (_, IdentityMode::Directory) => IdentitySource::Directory,
    }
}

/// Makes the account that the name service gave into that of a session on
/// another host. No helper judges its uid there, so this does.
pub(super) fn adapt(config: &Config, backend: &Backend, who: &mut PosixIdentity) -> Result<()> {
    if source_of(backend) != IdentitySource::Directory {
        return Ok(());
    }
    let own = (
        config.identity.allocated_uid_min,
        config.identity.allocated_uid_max,
    );
    let refused = NOBODYS.iter().chain([&own]);
    for (first, last) in refused {
        if (*first..=*last).contains(&who.uid) {
            return Err(Error::of(ErrorCode::IdentityUidRefused));
        }
    }
    if backend.kind == BackendKind::Kubernetes {
        // What the directory says of both is about its own hosts.
        who.home = pod::home(IdentityMode::Directory, &who.name);
        who.shell = PathBuf::from(SHELL);
    }
    Ok(())
}

impl Accounts {
    /// The identity whose numbers the last sign-in gave. The name service is
    /// not asked for them, and does not stand in for one that is missing.
    pub(super) async fn claimed(
        &self,
        user: UserId,
        name: String,
        method: SignInMethod,
        backend: &Backend,
        request_id: RequestId,
    ) -> Result<PosixIdentity> {
        let given = self.store.proposed_ids(user, method).await?;
        let given = given.unwrap_or_default();
        let (Some(uid), Some(gid)) = (given.uid, given.gid) else {
            tracing::warn!(%user, backend = backend.name, "the last sign-in did not give both the uid and the gid; see auth.oidc.uid_claim and auth.oidc.gid_claim");
            return Err(Error::of(ErrorCode::IdentityNoAccount));
        };
        let mut who = PosixIdentity {
            uid,
            gid,
            groups: Vec::new(),
            home: PathBuf::from("/home").join(&name),
            name,
            shell: PathBuf::from(SHELL),
        };
        who.check()?;
        let in_a_cluster = backend.kind == BackendKind::Kubernetes;
        if !in_a_cluster {
            // The name service may know more of them, and need not know them.
            match self.lookup.lookup(who.name.clone()).await?.answer {
                LookupAnswer::Found(known) => {
                    who.groups = known.groups;
                    who.home = known.home;
                    who.shell = known.shell;
                    who.check()?;
                }
                LookupAnswer::NotFound => {}
                LookupAnswer::Failed => {
                    return Err(Error::of(ErrorCode::IdentityDirectoryUnavailable));
                }
            }
        }
        adapt(&self.config, backend, &mut who)?;
        self.pin(
            user,
            &backend.name,
            IdentitySource::Directory,
            &who,
            request_id,
        )
        .await?;
        if in_a_cluster {
            let mapped = self.mapped.as_ref();
            let mapped =
                mapped.ok_or_else(|| Error::of(ErrorCode::IdentityDirectoryUnavailable))?;
            who.groups = mapped.groups(backend.name.clone(), user).await?;
        }
        Ok(who)
    }

    /// The identity that the Studio gives by itself. No account of this host
    /// is asked for, and no rule about names runs.
    pub(super) async fn allocated(
        &self,
        user: UserId,
        logins: &[LoginIdentity],
        backend: &Backend,
        request_id: RequestId,
    ) -> Result<PosixIdentity> {
        let known = self.store.user(user).await?;
        let known = known.ok_or_else(|| Error::of(ErrorCode::AccessDenied))?;
        let range = &self.config.identity;
        let want = Allocation {
            user_id: user,
            backend: backend.name.clone(),
            name: own_name(&known.name, logins).map(Into::into),
            range: (range.allocated_uid_min, range.allocated_uid_max),
        };
        let source = IdentitySource::Allocated;
        let event = |outcome| pinned_event(user, &backend.name, source, request_id, outcome);
        let given = self
            .store
            .allocate_identity(want, vec![event(Outcome::Success)], self.clock.now())
            .await
            .map_err(|mut error| {
                if error.code == ErrorCode::IdentityAllocationExhausted {
                    error
                        .message
                        .push_str(" The operator has to raise identity.allocated_uid_max.");
                    tracing::error!(backend = backend.name, "{}", error.message);
                }
                error
            });
        let account = self.pinned(given, || event(Outcome::Failed)).await?.account;
        Ok(PosixIdentity {
            uid: account.uid,
            gid: account.gid,
            groups: Vec::new(),
            home: pod::home(IdentityMode::Allocated, &account.name),
            name: account.name,
            shell: PathBuf::from(SHELL),
        })
    }
}

/// The name of a user in the Studio, where somebody chose it and an account
/// can have it. A name that the Studio made of the key of a login is nobody's
/// choice, and the entry of `root` in an image is not replaced.
fn own_name<'a>(name: &'a str, logins: &[LoginIdentity]) -> Option<&'a str> {
    let was_made = |l: &LoginIdentity| derived_name(l.method, &l.account_key) == name;
    let good = names::is_account_name(name) && name != "root" && !logins.iter().any(was_made);
    good.then_some(name)
}
