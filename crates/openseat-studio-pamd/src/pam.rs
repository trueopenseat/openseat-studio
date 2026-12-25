//! The call of PAM, through `nonstick`: a transaction for the service with
//! the name and `PAM_RHOST`, `pam_authenticate`, then `pam_acct_mgmt`. The
//! check of an account is the last call alone, without a host (DL-355). No
//! credential is set and no session is opened.
//!
//! The first hidden prompt is answered with the password and every other
//! prompt with an error. A batch with more than one hidden prompt fails as a
//! whole, before any copy of the password is made for it. Messages of the
//! modules are dropped: they may say why an account was refused.
//!
//! `nonstick` copies the answer into memory that libpam wipes at the end, and
//! drops its own copy without wiping it. The process ends right after.
//
// Adapted from the Hub, crates/openseat-pam/src/pam.rs at 4689afc. What
// differs: the results are the codes of the Studio, and the file of the
// service is opened by `open_trusted`.

use nonstick::conv::Exchange;
use nonstick::items::{Items, ItemsMut};
use nonstick::{AuthnFlags, Conversation, ErrorCode, PamShared, Transaction, TransactionBuilder};
use openseat_studio_types::error::ErrorCode as Code;
use openseat_studio_types::names;
use std::cell::Cell;
use std::ffi::{OsStr, OsString};
use std::path::Path;

/// Where Linux-PAM reads the file of a service.
const PAM_DIR: &str = "/etc/pam.d";

/// Why PAM did not let the person in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The code for the server.
    pub code: Code,
    /// What the log says: the step, and the name of the result.
    pub why: String,
}

/// The two calls that judge a person. Some results mean something else in
/// the second one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Authenticate,
    AcctMgmt,
}

/// The table of SIGN-04.
fn code_of(step: Step, result: ErrorCode) -> Code {
    use ErrorCode as E;
    match (step, result) {
        (Step::AcctMgmt, E::AccountExpired | E::PermissionDenied) => Code::IdentityAccountLocked,
        (Step::AcctMgmt, E::NewAuthTokRequired) => Code::AuthPasswordExpired,
        (_, E::AuthInfoUnavailable | E::Abort | E::SystemError | E::ServiceError) => {
            Code::IdentityDirectoryUnavailable
        }
        _ => Code::AuthInvalidCredentials,
    }
}

/// What the account check answers for a result of `pam_acct_mgmt`. A password
/// that has to be changed is not here: such an account is good.
fn code_of_account(result: ErrorCode) -> Code {
    use ErrorCode as E;
    match result {
        E::AccountExpired => Code::IdentityAccountExpired,
        E::PermissionDenied | E::AuthenticationError => Code::IdentityAccountLocked,
        E::UserUnknown => Code::IdentityNoAccount,
        _ => Code::IdentityDirectoryUnavailable,
    }
}

/// The name of a result as the manual of PAM writes it.
fn result_name(result: ErrorCode) -> String {
    use ErrorCode as E;
    match result {
        E::AuthenticationError => "PAM_AUTH_ERR",
        E::UserUnknown => "PAM_USER_UNKNOWN",
        E::MaxTries => "PAM_MAXTRIES",
        E::CredentialsInsufficient => "PAM_CRED_INSUFFICIENT",
        E::AccountExpired => "PAM_ACCT_EXPIRED",
        E::PermissionDenied => "PAM_PERM_DENIED",
        E::NewAuthTokRequired => "PAM_NEW_AUTHTOK_REQD",
        E::AuthInfoUnavailable => "PAM_AUTHINFO_UNAVAIL",
        E::Abort => "PAM_ABORT",
        E::SystemError => "PAM_SYSTEM_ERR",
        E::ServiceError => "PAM_SERVICE_ERR",
        E::ConversationError => "PAM_CONV_ERR",
        other => return format!("{other:?}"),
    }
    .to_owned()
}

/// Answers the first hidden prompt with the password, where there is one, and
/// nothing else.
struct Answerer<'a> {
    password: Option<&'a str>,
    answered: Cell<bool>,
}

impl Conversation for Answerer<'_> {
    fn communicate(&self, messages: &[Exchange]) {
        let hidden = messages
            .iter()
            .filter(|m| matches!(m, Exchange::MaskedPrompt(_)))
            .count();
        if hidden > 1 {
            // Nor does a later batch get the password.
            self.answered.set(true);
            for message in messages {
                message.set_error(ErrorCode::ConversationError);
            }
            return;
        }
        for message in messages {
            match message {
                Exchange::MaskedPrompt(prompt) if !self.answered.replace(true) => {
                    let answer = self.password.map(OsString::from);
                    prompt.set_answer(answer.ok_or(ErrorCode::ConversationError));
                }
                Exchange::Error(m) => m.set_answer(Ok(())),
                Exchange::Info(m) => m.set_answer(Ok(())),
                other => other.set_error(ErrorCode::ConversationError),
            }
        }
    }
}

/// Without the file Linux-PAM would use the one named `other`.
fn service_file() -> Result<(), Refusal> {
    crate::open_trusted(&Path::new(PAM_DIR).join(names::PRODUCT), 0)
        .map(drop)
        .map_err(|why| Refusal {
            code: Code::IdentityDirectoryUnavailable,
            why,
        })
}

/// A call that judges nobody and failed.
fn fault(step: &str, result: ErrorCode) -> Refusal {
    Refusal {
        code: Code::IdentityDirectoryUnavailable,
        why: format!("{step}: {}", result_name(result)),
    }
}

/// Asks PAM whether an account is good now, without a password. The name of
/// the result is the answer. It blocks.
pub fn check_account(user: &str) -> Result<&'static str, Refusal> {
    service_file()?;
    if user.is_empty() || user.contains('\0') {
        return Err(Refusal {
            code: Code::IdentityNoAccount,
            why: "no name, or a zero byte in it, which PAM cannot be given".into(),
        });
    }
    let nobody = Answerer {
        password: None,
        answered: Cell::new(false),
    };
    let mut transaction = TransactionBuilder::new_with_service(names::PRODUCT)
        .username(user)
        .build(nobody)
        .map_err(|e| fault("pam_start", e))?;
    match transaction.account_management(AuthnFlags::empty()) {
        Ok(()) => Ok("PAM_SUCCESS"),
        // It is asked for at the next sign-in, and no start waits for it.
        Err(ErrorCode::NewAuthTokRequired) => Ok("PAM_NEW_AUTHTOK_REQD"),
        Err(result) => Err(Refusal {
            code: code_of_account(result),
            why: format!("pam_acct_mgmt: {}", result_name(result)),
        }),
    }
}

/// Asks PAM about one password, and gives the name that the transaction
/// holds at the end, which a module may have changed. It blocks.
pub fn authenticate(user: &str, password: &str, client: &str) -> Result<OsString, Refusal> {
    service_file()?;
    if password.is_empty() || [user, password, client].iter().any(|t| t.contains('\0')) {
        return Err(Refusal {
            code: Code::AuthInvalidCredentials,
            why: "an empty password, or a zero byte, which PAM cannot be given".into(),
        });
    }
    let answerer = Answerer {
        password: Some(password),
        answered: Cell::new(false),
    };
    let refused = |step, name: &str, result| Refusal {
        code: code_of(step, result),
        why: format!("{name}: {}", result_name(result)),
    };
    let mut transaction = TransactionBuilder::new_with_service(names::PRODUCT)
        .username(user)
        .build(answerer)
        .map_err(|e| fault("pam_start", e))?;
    transaction
        .items_mut()
        .set_remote_host(Some(OsStr::new(client)))
        .map_err(|e| fault("pam_set_item", e))?;
    // A stack with `nullok` still refuses an account without a password.
    let flags = AuthnFlags::DISALLOW_NULL_AUTHTOK;
    transaction
        .authenticate(flags)
        .map_err(|e| refused(Step::Authenticate, "pam_authenticate", e))?;
    transaction
        .account_management(flags)
        .map_err(|e| refused(Step::AcctMgmt, "pam_acct_mgmt", e))?;
    transaction
        .items()
        .user()
        .map_err(|e| fault("pam_get_item", e))?
        .ok_or_else(|| Refusal {
            code: Code::IdentityNoAccount,
            why: "the transaction holds no name".into(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nonstick::conv::{ErrorMsg, InfoMsg, MaskedQAndA, QAndA};

    fn answerer() -> Answerer<'static> {
        Answerer {
            password: Some("secret"),
            answered: Cell::new(false),
        }
    }

    #[test]
    fn only_the_first_hidden_prompt_gets_the_password() {
        let answerer = answerer();
        let first = MaskedQAndA::new(OsStr::new("Password: "));
        let visible = QAndA::new(OsStr::new("login: "));
        let error = ErrorMsg::new(OsStr::new("Your account has expired"));
        let info = InfoMsg::new(OsStr::new("Last login"));
        answerer.communicate(&[
            error.exchange(),
            first.exchange(),
            visible.exchange(),
            info.exchange(),
        ]);
        assert_eq!(first.answer().unwrap(), OsString::from("secret"));
        assert_eq!(visible.answer(), Err(ErrorCode::ConversationError));
        assert_eq!(error.answer(), Ok(()));
        assert_eq!(info.answer(), Ok(()));
        let again = MaskedQAndA::new(OsStr::new("Password: "));
        answerer.communicate(&[again.exchange()]);
        assert_eq!(again.answer(), Err(ErrorCode::ConversationError));
    }

    /// AT-AUTH-03-14: there is no password to give.
    #[test]
    fn the_check_of_an_account_answers_no_prompt() {
        let nobody = Answerer {
            password: None,
            answered: Cell::new(false),
        };
        let hidden = MaskedQAndA::new(OsStr::new("Password: "));
        let visible = QAndA::new(OsStr::new("login: "));
        nobody.communicate(&[hidden.exchange(), visible.exchange()]);
        assert_eq!(hidden.answer(), Err(ErrorCode::ConversationError));
        assert_eq!(visible.answer(), Err(ErrorCode::ConversationError));
    }

    #[test]
    fn a_batch_with_two_hidden_prompts_fails_as_a_whole() {
        let answerer = answerer();
        let first = MaskedQAndA::new(OsStr::new("Password: "));
        let second = MaskedQAndA::new(OsStr::new("Code: "));
        answerer.communicate(&[first.exchange(), second.exchange()]);
        assert_eq!(first.answer(), Err(ErrorCode::ConversationError));
        assert_eq!(second.answer(), Err(ErrorCode::ConversationError));
        let later = MaskedQAndA::new(OsStr::new("Password: "));
        answerer.communicate(&[later.exchange()]);
        assert_eq!(later.answer(), Err(ErrorCode::ConversationError));
    }

    /// The table of the account check, with some that it does not name.
    #[test]
    fn results_of_the_account_check_become_codes() {
        use ErrorCode as E;
        for (result, code) in [
            (E::AccountExpired, Code::IdentityAccountExpired),
            (E::PermissionDenied, Code::IdentityAccountLocked),
            (E::AuthenticationError, Code::IdentityAccountLocked),
            (E::UserUnknown, Code::IdentityNoAccount),
            (E::AuthInfoUnavailable, Code::IdentityDirectoryUnavailable),
            (E::SystemError, Code::IdentityDirectoryUnavailable),
            (E::MaxTries, Code::IdentityDirectoryUnavailable),
        ] {
            assert_eq!(code_of_account(result), code, "{result:?}");
        }
    }

    /// The table of results, with one that it does not name.
    #[test]
    fn results_become_codes() {
        use ErrorCode as E;
        let both = [Step::Authenticate, Step::AcctMgmt];
        for step in both {
            for e in [
                E::AuthInfoUnavailable,
                E::Abort,
                E::SystemError,
                E::ServiceError,
            ] {
                assert_eq!(
                    code_of(step, e),
                    Code::IdentityDirectoryUnavailable,
                    "{e:?}"
                );
            }
            for e in [
                E::AuthenticationError,
                E::UserUnknown,
                E::MaxTries,
                E::CredentialsInsufficient,
                E::ConversationError,
            ] {
                assert_eq!(code_of(step, e), Code::AuthInvalidCredentials, "{e:?}");
            }
        }
        // Said before the password was right, these would tell an account
        // from a name that does not exist.
        for e in [
            E::AccountExpired,
            E::PermissionDenied,
            E::NewAuthTokRequired,
        ] {
            assert_eq!(code_of(both[0], e), Code::AuthInvalidCredentials, "{e:?}");
        }
        assert_eq!(
            code_of(both[1], E::AccountExpired),
            Code::IdentityAccountLocked
        );
        assert_eq!(
            code_of(both[1], E::PermissionDenied),
            Code::IdentityAccountLocked
        );
        assert_eq!(
            code_of(both[1], E::NewAuthTokRequired),
            Code::AuthPasswordExpired
        );
    }
}
