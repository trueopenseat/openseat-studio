//! The troubleshooting entry of every error code (AUDT-03). The API, the page
//! `/errors/{code}` and `openseat-studio error explain` show this one text.
//!
//! An entry gives checks and no diagnosis, never advises to weaken a
//! protection, and does not separate causes that the answer keeps together.
//! The match has no default arm, so a code without an entry does not compile.

use crate::api::ErrorEntry;
use crate::error::ErrorCode;

/// What a code is explained with: the checks, what the user can do, what the
/// operator can do, and whether to try again.
struct Text(&'static str, &'static str, &'static str, &'static str);

const NOTHING_FOR_USERS: &str = "Nothing in the Studio itself; tell your administrator the code.";
const FIX_AND_CHECK: &str = "Correct the key that the message names, run `openseat-studio check` and start the server again.";

impl ErrorCode {
    /// The entry of the code.
    #[must_use]
    pub fn entry(self) -> ErrorEntry {
        let Text(cause, user, operator, retryable) = text(self);
        ErrorEntry {
            code: self,
            what_happened: self.title().to_owned(),
            likely_cause: cause.to_owned(),
            user_action: user.to_owned(),
            operator_action: operator.to_owned(),
            retryable: retryable.to_owned(),
        }
    }
}

#[rustfmt::skip]
#[allow(clippy::too_many_lines)]
const fn text(code: ErrorCode) -> Text {
    use ErrorCode as C;
    match code {
        C::AccessDenied => Text(
            "Check that the id is right, that the object is yours, and that your role covers the action. The answer is the same for all of these.",
            "Work with your own objects, or ask an administrator to do it for you.",
            "Look up the request id in the audit log, and check the roles of the person.",
            "No. The answer stays the same until ownership or a role changes."),
        C::AgentAlreadyConnected => Text(
            "Check whether an agent of the same session is still connected, for example after its process was started a second time.",
            "Nothing; the agent that is connected goes on serving the session.",
            "Look for a second agent process of the session on its host.",
            "No. A second connection is refused while the first one lives."),
        C::AgentCredentialRevoked => Text(
            "Check whether the session was stopped, deleted or started anew, or whether an administrator ended its agent.",
            "Resume the session, which gives it a new agent.",
            "Look for `agent.revoked` and the events of the session in the audit log.",
            "No. Only a new start of the session gives a new credential."),
        C::AgentLaunchTokenInvalid => Text(
            "Check whether the agent started late, started twice, or belongs to an earlier start of the session.",
            "Resume the session if it failed.",
            "Compare the clocks of the hosts and `agent.launch_token_ttl` with the time that a start takes.",
            "No. A token that was refused once stays refused."),
        C::AgentNotConnected => Text(
            "Check the state of the session, and whether it only just started or lost its connection a moment ago.",
            "Wait a few seconds and open the session again; if that does not help, stop and resume it.",
            "Read the `agent` log of the session, and check that its host reaches the agent endpoint.",
            "Yes, once the session runs and its agent is connected."),
        C::AgentProtocolError => Text(
            "Check that the agent and the server come from the same release.",
            "Resume the session; if it happens again, tell your administrator.",
            "Read the `agent` log and compare the versions of the agent and of the server.",
            "No. The same agent breaks the connection again."),
        C::AgentStreamRefused => Text(
            "Check that the product or the port in the session is listening, and that the session is not ending.",
            "Start what should listen in the session, then try again.",
            "Read the `agent` log; it holds the reason of the refusal.",
            "Yes, once something listens on the target."),
        C::AgentVersionUnsupported => Text(
            "Check whether the session has been running since before an upgrade of the Studio.",
            "Stop and resume the session, so that it gets the current agent.",
            "Install the agent of the same release as the server on every host that runs sessions.",
            "No. Not before the session runs a supported agent."),
        C::AgentWrongSession => Text(
            "Check whether an agent was given the files of another session.",
            "Resume your session; if it happens again, tell your administrator.",
            "Look up the request in the audit log and find the process that connected.",
            "No. The same connection is refused again."),
        C::ApiVersionUnsupported => Text(
            "Check the version in the path. This server answers under `/api/v1`.",
            "Use a client that fits the release of the Studio.",
            "Tell the users of old clients which version the server has.",
            "No. The version has to change first."),
        C::AuthBrokerUnavailable => Text(
            "Check whether the service that signs in host accounts is installed and running.",
            "Try again in a few minutes, or use another way to sign in where the page offers one.",
            "Run `openseat-studio check` and read the log of the sign-in service.",
            "Yes, once the service answers again."),
        C::AuthDeviceDenied => Text(
            "Check whether you, or somebody with your code, chose to refuse the request.",
            "Run `openseat-studio login` again and approve the code that it shows.",
            "Nothing, unless people report requests that they did not make.",
            "No. Start a new sign-in."),
        C::AuthDeviceExpired => Text(
            "Check how long the code was open before it was approved.",
            "Run `openseat-studio login` again and approve the new code soon.",
            "Nothing.",
            "No. Start a new sign-in."),
        C::AuthDevicePending => Text(
            "The code has not been approved in a browser yet.",
            "Open the address that the command shows, and approve the code there.",
            "Nothing.",
            "Yes, after the interval that the answer names."),
        C::AuthFlowInvalid => Text(
            "Check whether the page was open for a long time, was used twice, or was opened in another browser.",
            "Go to the sign-in page and start again.",
            "Check that a proxy in front passes cookies on unchanged.",
            "No. A new sign-in is needed."),
        C::AuthInsufficientScope => Text(
            "Check the scopes of the token. `read`, `session` and `admin` do not include one another.",
            "Make a token with the scope that the action needs, and revoke the old one.",
            "Nothing; the scopes are chosen by the owner of the token.",
            "No. The same token is refused again."),
        C::AuthInvalidCredentials => Text(
            "Check the spelling of the name, the keyboard layout and the caps lock key. The answer does not say which of the two is wrong.",
            "Type both again. If you forgot the password, ask an administrator for a new one.",
            "Reset the password for the person if they ask, and look for many failures in the audit log.",
            "Yes, with the right name and password. Repeated failures are slowed down."),
        C::AuthInvalidToken => Text(
            "Check that the whole token is sent and that it is still in the list of your tokens. The answer does not say why it is refused.",
            "Make a new token, or run `openseat-studio login`.",
            "Look up the events of the owner's tokens in the audit log.",
            "No. The same token is refused again."),
        C::AuthNotPermitted => Text(
            "Check whether the account belongs to the people who are admitted here.",
            "Ask an administrator for access.",
            "Check the rules that admit people, and whether the user is disabled.",
            "No. The rules or the account have to change first."),
        C::AuthOriginRefused => Text(
            "Check whether the request was sent by another site, or through another address than that of the Studio.",
            "Open the Studio at its own address and do it there.",
            "Check that `server.host` and `server.public_port` are the address that people use.",
            "No. Another origin stays refused."),
        C::AuthPamTimeout => Text(
            "Check whether the account directory or a second factor of the host was slow.",
            "Try again in a few minutes.",
            "Try a sign-in on the host itself and check the directory that it asks.",
            "Yes, once the host answers in time."),
        C::AuthPasswordExpired => Text(
            "Check the age of the password of your host account.",
            "Change the password on the host, then sign in here.",
            "Help the person to change it with the tools of the host.",
            "No. The password has to be changed first."),
        C::AuthRateLimited => Text(
            "Check whether a program or a saved password keeps trying with an old value.",
            "Wait for the time that the answer names, then try once with the right password.",
            "Look at the failures in the audit log. If all people seem to come from one address, check `server.trusted_proxies`.",
            "Yes, after the time that the answer names."),
        C::AuthReauthRequired => Text(
            "The action needs a sign-in of the last five minutes, in a browser.",
            "Sign in again and repeat the action.",
            "If a new sign-in does not help, look whether the sign-in provider says when a person signed in (`auth_time`). Where it does not, give the administrators a password of the Studio as well. A token can never do this.",
            "Yes, after a new sign-in."),
        C::AuthSamlRefused => Text(
            "Check whether the page was reloaded or was open for long, and whether the clocks of both servers are right.",
            "Start the sign-in again from the Studio.",
            "Compare the settings of the identity provider with those of the Studio, and the clocks.",
            "No. Only a new sign-in gives a new answer."),
        C::AuthSessionExpired => Text(
            "Check whether you were away for long, signed out in another window, or changed your password.",
            "Sign in again.",
            "Look at `auth.session_idle` and `auth.session_max` if it happens too soon.",
            "Yes, after signing in."),
        C::AuthSlowDown => Text(
            "The program asked again sooner than it was told to.",
            "Wait; the command goes on by itself.",
            "Nothing.",
            "Yes, after the longer interval that the answer names."),
        C::BackupInvalid => Text(
            "Check whether the copy of the directory was complete and whether a file was changed later.",
            NOTHING_FOR_USERS,
            "Take another backup, or copy this one again from where it was made.",
            "No. The same directory fails again."),
        C::ConfigBackendName => Text(
            "Check the names in the `[[backends]]` tables.",
            NOTHING_FOR_USERS,
            FIX_AND_CHECK,
            "No. The configuration has to change first."),
        C::ConfigBadValue => Text(
            "Check the type, the unit and the range of the value.",
            NOTHING_FOR_USERS,
            FIX_AND_CHECK,
            "No. The value has to change first."),
        C::ConfigDefaultBackend => Text(
            "Check how many `[[backends]]` tables have `default = true`.",
            NOTHING_FOR_USERS,
            "Mark exactly one backend as the default, and run `openseat-studio check`.",
            "No. The configuration has to change first."),
        C::ConfigFileUnreadable => Text(
            "Check the path, and whether the account of the Studio may read the file.",
            NOTHING_FOR_USERS,
            "Correct the path or the rights, and run `openseat-studio check` as the account of the Studio.",
            "Yes, once the file can be read."),
        C::ConfigMissingKey => Text(
            "Check whether the table of the key is there and the key is spelled right.",
            NOTHING_FOR_USERS,
            "Add the key that the message names, and run `openseat-studio check`.",
            "No. The configuration has to change first."),
        C::ConfigParseError => Text(
            "Check quotes, brackets and tables near the line that the message names.",
            NOTHING_FOR_USERS,
            "Correct the file and run `openseat-studio check`.",
            "No. The file has to change first."),
        C::ConfigRenamedKey => Text(
            "Check whether the file was written for an older release.",
            NOTHING_FOR_USERS,
            "Use the new name that the message gives, and run `openseat-studio check`.",
            "No. The configuration has to change first."),
        C::ConfigSecretFileMissing => Text(
            "Check the path, and whether the account of the Studio may enter every directory of it.",
            NOTHING_FOR_USERS,
            "Put the file in place, owned by the account of the Studio or by root, and run `openseat-studio check`.",
            "Yes, once the file is there and can be read."),
        C::ConfigSecretFileMode => Text(
            "Check the owner and the mode of the file.",
            NOTHING_FOR_USERS,
            "Set the mode to 0600 with the account of the Studio as owner. If others could read the secret, replace it.",
            "Yes, once only the owner can read the file."),
        C::ConfigUnknownKey => Text(
            "Check the spelling of the key and the table that it stands in, and whether this release has it. A secret belongs in a file, not in the configuration.",
            NOTHING_FOR_USERS,
            "Correct or remove the key that the message names, and run `openseat-studio check`.",
            "No. The configuration has to change first."),
        C::ConfigUnsafeNeedsFlag => Text(
            "Check which setting the message names, and whether it is needed at all.",
            NOTHING_FOR_USERS,
            "Prefer the safe value. The flag is for development, and is reported at every start.",
            "No. The configuration has to change first."),
        C::EnvironmentBuildFailed => Text(
            "Read the build log from its end: a step of the build failed, or took too long.",
            "Correct the files of the repository and start again.",
            "Look at `builds.build_timeout` if builds that are right take longer.",
            "Yes, once the files or the limit have changed."),
        C::EnvironmentBuilderUnavailable => Text(
            "Check whether the builder is installed, running and reachable.",
            "Start from a preset in the meantime.",
            "Run `openseat-studio check` and look at `builds.builder_image`.",
            "Yes, once the builder works."),
        C::EnvironmentCloneCredentialRefused => Text(
            "Check whether the credential is for this host, has expired or was revoked.",
            "Store a credential that works and may only read the repository.",
            "Look at `repositories.allow_stored_credentials` and `repositories.credential_ttl`.",
            "Yes, with a credential that works."),
        C::EnvironmentCloneFailed => Text(
            "Check the address, the branch and whether the repository needs a credential.",
            "Correct the address, or store a credential for the host.",
            "Look at `repositories.allowed_hosts` and whether the host can be reached.",
            "Yes, once the cause is corrected."),
        C::EnvironmentComposeUnsupported => Text(
            "Check the devcontainer file for `dockerComposeFile`, `service` or `runServices`.",
            "Describe the environment with one image or one Dockerfile instead.",
            "Nothing.",
            "No. The file has to change first."),
        C::EnvironmentConfigInvalid => Text(
            "Check the property that the message names.",
            "Correct the devcontainer file and start again.",
            "Nothing.",
            "Yes, once the file is right."),
        C::EnvironmentConfigNotFound => Text(
            "Check that the repository has a `devcontainer.json`, and which one is meant if there are several.",
            "Add the file, or name its place when you start.",
            "Nothing.",
            "Yes, once there is one configuration to use."),
        C::EnvironmentFeatureNotAllowed => Text(
            "Check the Features of the devcontainer file against what is allowed here.",
            "Remove the Feature, or ask your administrator whether it can be allowed.",
            "Review the Feature, then pin it in `repositories.feature_allowlist`.",
            "No. The Feature has to be removed or allowed first."),
        C::EnvironmentForbiddenProperty => Text(
            "Check the property that the message names; the base image or a Feature can bring it too.",
            "Remove the property. It is never granted, whoever asks.",
            "Nothing; there is no setting that grants it.",
            "No. The property has to go first."),
        C::EnvironmentImageNotAvailable => Text(
            "Check whether the image is named by its digest and is in the registry of this installation.",
            "Choose another preset, or ask your administrator for the image.",
            "Bring the image to the hosts that run sessions, and run `openseat-studio check`.",
            "Yes, once the image is there."),
        C::EnvironmentLifecycleFailed => Text(
            "Read the start-up log: a command of the repository ended with an error or took too long.",
            "Correct the command and run it again in the session.",
            "Look at `builds.lifecycle_timeout` if commands that are right take longer.",
            "Yes, in the session itself."),
        C::EnvironmentProcessBackendRefused => Text(
            "Check which backend was chosen. A repository environment needs one that runs containers.",
            "Choose a backend that runs containers, or start from a preset.",
            "Offer a backend with containers if people need repository environments.",
            "No. Another backend or a preset is needed."),
        C::EnvironmentRepositoryDisabled => Text(
            "Check whether this installation offers starts from a repository.",
            "Start from a preset and clone the repository in the session.",
            "Set up a builder and `repositories.enabled` if you want to offer it.",
            "No. The configuration has to change first."),
        C::EnvironmentSessionUserRefused => Text(
            "Check `remoteUser`, `containerUser` and the `USER` of the image: none may be root.",
            "Name an ordinary user in the devcontainer file.",
            "Nothing.",
            "No. The files have to change first."),
        C::ExtensionVersionUnsupported => Text(
            "Check for which release the extension was written.",
            NOTHING_FOR_USERS,
            "Install a version of the extension that fits this release, and run `openseat-studio check`.",
            "No. The extension has to change first."),
        C::HelperBadRequest => Text(
            "Check that the server and the launch helper come from the same release.",
            "Tell your administrator the request id.",
            "Install both from one release. If they are, report it with the log of the helper.",
            "No. The same request is refused again."),
        C::HookFailed => Text(
            "Check the log of the server for what the hook answered.",
            "Tell your administrator the request id.",
            "Run the hook by hand with the same input, and look at its time limit and `on_failure`.",
            "Yes, once the hook works."),
        C::IdentityAccountExpired => Text(
            "Check the expiry date of the host account.",
            "Ask your administrator to renew the account.",
            "Renew the account with the tools of the host or of the directory.",
            "No. The account has to be renewed first."),
        C::IdentityAccountLocked => Text(
            "Check whether the account was locked by hand or after wrong passwords.",
            "Ask your administrator to unlock the account.",
            "Find out why it was locked before you unlock it on the host.",
            "No. The account has to be unlocked first."),
        C::IdentityAllocationExhausted => Text(
            "Check how many users have a number from the range of the Studio.",
            NOTHING_FOR_USERS,
            "Raise `identity.allocated_uid_max` to a range that nothing else uses, and run `openseat-studio check`.",
            "No. The range has to grow first."),
        C::IdentityChanged => Text(
            "Check whether the account was made anew or got another number since the user first started a session.",
            "Ask your administrator. Your sessions wait until it is settled.",
            "Find out whether it is the same person. Only then clear the recorded account on the page of the user.",
            "No. An administrator has to settle it first."),
        C::IdentityDirectoryUnavailable => Text(
            "Check whether the directory that the host asks for accounts is up.",
            "Try again in a few minutes.",
            "Look the account up on the host itself, and check the directory service.",
            "Yes, once the directory answers."),
        C::IdentityGroupNotAllowed => Text(
            "Check the groups of the host account against `allowed_groups` of the launch helper.",
            "Ask your administrator for access to sessions on this host.",
            "Add the account to an allowed group if the person should have sessions.",
            "No. The groups have to change first."),
        C::IdentityHomeMissing => Text(
            "Check whether the home directory of the account exists on this host and is mounted.",
            "Ask your administrator to make your home directory.",
            "Make the home, or let the launch helper do it with `prepare_home`, and run `openseat-studio check`.",
            "Yes, once the home is there."),
        C::IdentityHomeNotOwned => Text(
            "Check the owner and the mode of the home and of the directories above it.",
            "Ask your administrator to put your home directory in order.",
            "Give the home to its account, and take the write right from everybody else.",
            "No. The home has to be put in order first."),
        C::IdentityMappingConflict => Text(
            "Check whether another user already has this account, or two rules give different ones.",
            "Ask your administrator which account is yours.",
            "Correct `[[identity.mapping]]` or the recorded accounts, so that each account belongs to one user.",
            "No. The mapping has to change first."),
        C::IdentityNoAccount => Text(
            "Check whether an account with your sign-in name exists on the host of the backend.",
            "Ask your administrator for an account, or choose another backend.",
            "Make the account, or map the user to one in `[[identity.mapping]]`.",
            "No. An account has to exist first."),
        C::IdentitySubidMissing => Text(
            "Check the ranges of the account in `/etc/subuid` and `/etc/subgid`.",
            "Ask your administrator.",
            "Give the account ranges that overlap with no other, and run `openseat-studio check`.",
            "Yes, once the ranges are there."),
        C::IdentityUidRefused => Text(
            "Check the number of the account against `min_uid` and `max_uid` of the launch helper. Number 0 is never allowed.",
            "Ask your administrator. A session never runs as root.",
            "Give the person an ordinary account with a number in the range.",
            "No. The account has to change first."),
        C::IdentityUnmapped => Text(
            "Check whether an administrator has made a user for this sign-in.",
            "Ask your administrator to add you.",
            "Make the user, or link the sign-in to the user that exists.",
            "No. The user has to exist first."),
        C::InternalUnexpected => Text(
            "The Studio does not know the cause. The request id of the answer leads to it in the log.",
            "Try once more. If it happens again, give your administrator the request id.",
            "Find the request id in the log of the server and report what stands there.",
            "Once. After that it is a matter for a report, not for more attempts."),
        C::KubernetesAdmissionBoundaryBroken => Text(
            "Check whether the admission rule is installed, and who may bypass it.",
            NOTHING_FOR_USERS,
            "Install the rule of this release, look at `backends[].operator_subjects`, and run `openseat-studio check`.",
            "No. The rule has to hold first."),
        C::KubernetesClusterTooOld => Text(
            "Check the version of the cluster against the oldest one that this release supports.",
            NOTHING_FOR_USERS,
            "Upgrade the cluster, or correct the access that reads its version.",
            "No. The cluster has to be upgraded first."),
        C::KubernetesNetworkPolicyUnverified => Text(
            "Check whether the network of the cluster enforces policies, and which policies select session pods.",
            NOTHING_FOR_USERS,
            "Run the network test of the installation and record it with `openseat-studio backend record-network-evidence`.",
            "No. The network has to be verified first."),
        C::KubernetesRoleInsufficient => Text(
            "Check whether the role of the Studio has a right too few or too many.",
            NOTHING_FOR_USERS,
            "Apply the role of this release unchanged, and run `openseat-studio check`.",
            "No. The role has to change first."),
        C::LauncherBackendNotAllowed => Text(
            "Check which backends you are offered.",
            "Choose a backend from your list, or ask an administrator for access.",
            "Look at `allow_users`, `allow_groups` and `allow_roles` of the backend.",
            "No. The access has to change first."),
        C::LauncherObjectConflict => Text(
            "Check whether something was made by hand under the name of a session, or two installations share one host.",
            "Try again later, and tell your administrator if it stays.",
            "Look at the list of orphans, find out whose object it is, and remove it if it is a leftover.",
            "Yes, once the other object is gone."),
        C::LauncherProtectionMissing => Text(
            "Check which protection the message names, and what the check says about the backend.",
            "Choose another backend or profile if you have one, or tell your administrator.",
            "Run `openseat-studio check` and give the host what the protection needs.",
            "No. The backend has to provide the protection first."),
        C::LauncherStartFailed => Text(
            "Read the start-up log of the session; the backend refused or failed to start it.",
            "Try again, and tell your administrator the request id if it stays.",
            "Look up the request id in the logs of the server and of the launch helper, and check memory and disk.",
            "Yes, once the backend can start sessions again."),
        C::LauncherStopFailed => Text(
            "Check whether the backend answers and whether the session still runs there.",
            "Wait; the Studio keeps trying.",
            "Look at the session on its host. A deletion that keeps failing can be forced by an administrator.",
            "Yes, once the backend can remove the session."),
        C::LauncherUnavailable => Text(
            "Check whether the service that starts sessions is running.",
            "Try again in a few minutes. Your sessions and your home are not affected.",
            "Run `openseat-studio check` and look at the launch helper.",
            "Yes, once the backend answers."),
        C::ListenerAddressInUse => Text(
            "Check which program listens on the address, and whether another Studio runs already.",
            NOTHING_FOR_USERS,
            "Stop the other program or change `server.listen`, and run `openseat-studio check`.",
            "Yes, once the address is free."),
        C::OfflineArtefactMissing => Text(
            "Check whether a mirror of the site has what the message names, by that digest, and whether the list of the operator names it.",
            "Choose another preset, or tell your administrator what the message names.",
            "Put it into the mirror by its digest. Name it in `/etc/openseat-studio/artefacts.toml` with `[[artefacts]]` and below it `kind = \"image\"` or `\"extension\"`, `artefact = \"registry.example.org/name\"` or `\"publisher.name@1.2.3\"`, and `digest = \"sha256:...\"`. Then run `openseat-studio check`.",
            "Yes, once it is in the mirror and in the list."),
        C::PamdBadRequest => Text(
            "Check that the server and the sign-in service come from the same release.",
            "Tell your administrator the request id.",
            "Install both from one release. If they are, report it with the log of the service.",
            "No. The same request is refused again."),
        C::PolicyDenied => Text(
            "Check with your administrator what may be started here. The answer names a reason and no rule.",
            "Choose another type, profile or backend, or ask your administrator.",
            "Ask for an explanation of the decision with `openseat-studio policy explain`.",
            "No. The launch or the policy has to change first."),
        C::PresetNotOffered => Text(
            "Check which presets you are offered.",
            "Choose a preset from your list, or ask an administrator for access.",
            "Look at the access lists of the preset.",
            "No. The access has to change first."),
        C::PresetProfileNotOffered => Text(
            "Check which profiles the preset lists.",
            "Choose one of them, or leave the profile out to get the default.",
            "Add the profile to the preset if it should be offered.",
            "No. Choose an offered profile first."),
        C::PresetTypeNotOffered => Text(
            "Check which session types the preset lists.",
            "Choose one of them, or leave the type out to get the default.",
            "Add the type to the preset if it should be offered.",
            "No. Choose an offered type first."),
        C::PresetUnknown => Text(
            "Check the spelling, and whether the preset was removed since the session was made.",
            "Choose a preset from your list.",
            "Look at the `[[presets]]` tables.",
            "No. Name a preset that exists first."),
        C::ProfileUnknown => Text(
            "Check the spelling of the profile.",
            "Choose a profile from the list.",
            "Look at the `[[profiles]]` tables.",
            "No. Name a profile that exists first."),
        C::ProxyHandoffInvalid => Text(
            "Check whether the address was used before, was open for long, or was opened in another browser.",
            "Open the session again from the Studio.",
            "Check that a proxy in front passes cookies and addresses on unchanged.",
            "No. Opening the session again gives a new link."),
        C::ProxyLadderRefused => Text(
            "Check which addresses the operator set up for the content of sessions.",
            "Ask your administrator; it is a matter of the installation.",
            "Set up `content.domain` with its name service and certificate, and run `openseat-studio check`.",
            "No. The setup has to change first."),
        C::ProxyOriginMismatch => Text(
            "Check whether another site or another session sent the request.",
            "Use the session in its own window, opened from the Studio.",
            "Check that a proxy in front does not change the `Host` and `Origin` headers.",
            "No. Another origin stays refused."),
        C::ProxyRateLimited => Text(
            "Check whether a program keeps asking for something that is refused.",
            "Wait a minute, then open the session again from the Studio.",
            "Look at `server.trusted_proxies` if all people seem to come from one address.",
            "Yes, after the time that the answer names."),
        C::ProxySessionNotRunning => Text(
            "Check the state of the session in the Studio.",
            "Resume the session, wait until it runs, and open it.",
            "Nothing, unless sessions stop without a reason.",
            "Yes, once the session runs."),
        C::ProxyUpstreamInvalid => Text(
            "Check whether the product or the program behind the port speaks HTTP.",
            "Restart the program in the session.",
            "Read the `agent` log, and check that the version of the product is supported.",
            "No. The program has to give a valid answer first."),
        C::RequestCsrfRefused => Text(
            "Check whether the page was open for long, or you signed in again since.",
            "Load the page again and send the form once more.",
            "Check that a proxy in front does not keep pages of the Studio.",
            "Yes, from a page that was loaded again."),
        C::RequestIdempotencyConflict => Text(
            "Check whether the program uses one key for two different requests.",
            "Use a new key for a new request.",
            "Nothing.",
            "No. Not with this key."),
        C::RequestInvalid => Text(
            "Check the path, the method, the names and the values against the description of the API.",
            "Correct what the message names and send it again.",
            "Nothing, unless a page of the Studio itself sent it. Then report it.",
            "Yes, with a corrected request."),
        C::RequestPreconditionFailed => Text(
            "Check whether somebody else changed the object in the meantime.",
            "Read it again and repeat your change with the new `If-Match`.",
            "Nothing.",
            "Yes, with the current version."),
        C::RestoreRefused => Text(
            "Read the report of the dry run; it names what is in the way.",
            NOTHING_FOR_USERS,
            "Resolve what the report names and make the dry run again. Do not work around it.",
            "No. The cause that the report names has to go first."),
        C::RoleLastAdministrator => Text(
            "Check who else is an administrator and can sign in.",
            "Make another person an administrator first.",
            "Give a second person the role, then repeat the change.",
            "No. Another administrator is needed first."),
        C::ScriptEvaluationFailed => Text(
            "Check the line that the message names, and whether the script returns a valid plan.",
            NOTHING_FOR_USERS,
            "Correct the script and run `openseat-studio check`.",
            "Yes, once the script is right."),
        C::ScriptLimitExceeded => Text(
            "Check the script for a loop that is too long or a value that is too large.",
            NOTHING_FOR_USERS,
            "Make the script do less. It only has to describe a session.",
            "Yes, once the script stays inside its limits."),
        C::ScriptLoadRefused => Text(
            "Check the script for `load()`.",
            NOTHING_FOR_USERS,
            "Put everything that the script needs into its one file.",
            "No. The script has to change first."),
        C::ServerAlreadyRunning => Text(
            "Check whether the Studio runs already on this host.",
            NOTHING_FOR_USERS,
            "Stop the other server first, or give this one a data directory and a store of its own.",
            "Yes, once the other server has stopped."),
        C::SessionDraining => Text(
            "An upgrade of the Studio is being prepared.",
            "Wait for the end of the upgrade. Running sessions go on.",
            "Finish the upgrade, or end the pause with `openseat-studio upgrade prepare --end-drain`.",
            "Yes, once the upgrade is over."),
        C::SessionHomeUnsupported => Text(
            "Check the value of `home` in the request.",
            "Leave `home` out, or use the value that this backend supports.",
            "Nothing.",
            "Yes, with a supported value."),
        C::SessionInvalidTransition => Text(
            "Check the state of the session now; it may have changed since the page was loaded.",
            "Load the page again and choose an action that it offers.",
            "Nothing.",
            "No. The session has to reach another state first."),
        C::SessionKeepAliveRefused => Text(
            "Check whether the session has an idle warning, and whether it has reached its longest time.",
            "Save your work. A stopped session can be resumed.",
            "Look at the limits of idle sessions if they are too short for people's work.",
            "No. Not before there is a new warning that allows it."),
        C::SessionLimitReached => Text(
            "Check your list: sessions that failed or were lost count too.",
            "Stop or delete a session that you do not need.",
            "Look at `lifecycle.max_active_per_user`.",
            "Yes, once one of the sessions is stopped."),
        C::SessionOperationInProgress => Text(
            "Check whether a start, a stop or a deletion of the session is still running.",
            "Wait until it has finished, then try again.",
            "Look at the backend if it does not finish.",
            "Yes, once the other operation has finished."),
        C::SessionTypeDefinitionInvalid => Text(
            "Check the key that the message names, and `definition_version`.",
            NOTHING_FOR_USERS,
            "Correct the definition and run `openseat-studio check`.",
            "No. The definition has to change first."),
        C::SessionTypeDisabled => Text(
            "Check which session types this installation offers.",
            "Choose another type.",
            "Add the type to `[session_types]` if it should be offered.",
            "No. The type has to be enabled first."),
        C::SessionTypeExtensionNotAllowed => Text(
            "Check the content of the mirror against the list in `[extensions]`.",
            "Use the extensions that are offered.",
            "Remove the extension from the mirror, or review it and add it to the list.",
            "No. The mirror and the list have to agree first."),
        C::SessionTypeForbiddenGallery => Text(
            "Check the address of the gallery. The terms of some galleries do not allow this use.",
            NOTHING_FOR_USERS,
            "Use Open VSX or a mirror of it in `[extensions]`.",
            "No. The address has to change first."),
        C::SessionTypeForbiddenProduct => Text(
            "Check the product of the definition. The licences of some products do not allow this use.",
            "Choose another session type.",
            "Define the type with a product whose licence allows it.",
            "No. The definition has to change first."),
        C::SessionTypeGalleryUnavailable => Text(
            "Check whether the gallery can be reached and serves the versions of the list.",
            "Work without new extensions in the meantime.",
            "Run `openseat-studio check --probe-external` and look at the mirror.",
            "Yes, once the gallery answers."),
        C::SessionTypeUnavailable => Text(
            "Check whether the product is installed where sessions run, and in which version.",
            "Choose another session type, or tell your administrator.",
            "Install a supported version of the product, and run `openseat-studio check`.",
            "Yes, once a supported version is installed."),
        C::SessionTypeUnknown => Text(
            "Check the spelling of the type.",
            "Choose a type from the list.",
            "Look at `[session_types]` and at the definitions.",
            "No. Name a type that exists first."),
        C::SharingAudienceNotAllowed => Text(
            "Check with whom ports may be shared here.",
            "Share with fewer people, by name or by group.",
            "Nothing, unless the limit of the installation is not what you want.",
            "No. Choose a smaller audience first."),
        C::SharingGrantExpired => Text(
            "Check the end of the share.",
            "Ask the owner of the session to share the port again.",
            "Nothing.",
            "No. A new share is needed."),
        C::SharingGrantLimitReached => Text(
            "Check the list of shares of the session.",
            "End a share that is not needed.",
            "Look at `sharing.max_grants_per_session`.",
            "Yes, once a share has ended."),
        C::SharingLinkExpired => Text(
            "Check the end of the link.",
            "Ask whoever sent the link for a new one.",
            "Nothing.",
            "No. A new link is needed."),
        C::SharingLinkInvalid => Text(
            "Check that the whole link was copied. The answer does not say more.",
            "Ask whoever sent the link for a new one.",
            "Nothing.",
            "No. The same link stays refused."),
        C::SharingLinkRateLimited => Text(
            "Check whether many people or a program use the link at once.",
            "Wait for the time that the answer names.",
            "Look up the use of the link in the audit log.",
            "Yes, after the time in `Retry-After`."),
        C::SharingNotShareable => Text(
            "Check that a program listens on the port, and that it is not the port of the product itself.",
            "Start the program in the session, then share its port.",
            "Nothing.",
            "Yes, once something that can be shared listens on the port."),
        C::SharingPrincipalUnknown => Text(
            "Check the spelling of the user or group. The person must have signed in here before.",
            "Correct the name.",
            "Nothing.",
            "Yes, with a name that exists."),
        C::SharingPublicDisabled => Text(
            "Check whether this installation offers public links.",
            "Share with named people instead.",
            "Nothing, unless you decide to offer public links.",
            "No. Choose another audience first."),
        C::SshAuthenticationFailed => Text(
            "Check that you are signed in on the command line, and as the owner of the session.",
            "Run `openseat-studio login` and connect again.",
            "Look up the refusal in the audit log.",
            "No. A new sign-in is needed."),
        C::SshChannelRefused => Text(
            "Check which kind of forwarding the client asks for.",
            "Switch off agent, X11 or remote forwarding in the settings of your client.",
            "Nothing; these channels are never opened.",
            "No. The same channel stays refused."),
        C::SshDisabled => Text(
            "Check whether this installation offers SSH.",
            "Use the session in the browser.",
            "Set `ssh.enabled` if you want to offer it, and run `openseat-studio check`.",
            "No. The configuration has to change first."),
        C::SshHostKeyMismatch => Text(
            "Check that the command line and the server come from releases that fit together.",
            "Update `openseat-studio` and connect again. Do not accept an unknown key.",
            "Read the `agent` log for how the key was made.",
            "No. The key has to be readable first."),
        C::SshIdentityMismatch => Text(
            "Check the user name in the settings of your SSH client.",
            "Use the settings that `openseat-studio` writes, without a name of your own.",
            "Nothing.",
            "No. The name has to change first."),
        C::SshLadderRefused => Text(
            "Check which addresses the operator set up for the content of sessions.",
            "Use the session in the browser, and tell your administrator.",
            "Set up `content.domain` with its name service and certificate, and run `openseat-studio check`.",
            "No. The setup has to change first."),
        C::SshLimitReached => Text(
            "Check how many connections your editors hold open.",
            "Close a connection that you do not need.",
            "Look at the limits of SSH if they are too low for people's work.",
            "Yes, once a connection is closed."),
        C::SshSessionNotRunning => Text(
            "Check the state of the session.",
            "Resume the session, then connect again.",
            "Nothing.",
            "Yes, once the session runs."),
        C::StorageCleanupFailed => Text(
            "Check whether the storage can be reached and is not in use.",
            NOTHING_FOR_USERS,
            "Correct what the message names, make a new report and run the cleanup again.",
            "Yes, once the storage can be removed."),
        C::StorageCleanupRefused => Text(
            "Check whether the user still has a session, and how old the report is.",
            NOTHING_FOR_USERS,
            "Make a new report and look at the reason that it gives. Do not remove the files by hand.",
            "No. The reason has to go first."),
        C::StoreKeysDiffer => Text(
            "Check whether `server.keys_dir` names the right directory, and whether another server or another installation made the store.",
            NOTHING_FOR_USERS,
            "Copy the key files of the server that made the store, each with the mode 0600. Only where they are lost for good, write the word of the message into the file `replaced-keys` beside the new keys. What the old keys sealed is lost then.",
            "No. The keys have to agree first, or the loss has to be confirmed."),
        C::StoreLeaseHeld => Text(
            "Check whether another server uses the same store. After a crash the claim ends by itself.",
            NOTHING_FOR_USERS,
            "Let one server run. This one waits and takes over when the other ends.",
            "Yes. The server tries again by itself."),
        C::StoreMigrationFailed => Text(
            "Check the space on the disk and the log of the server.",
            NOTHING_FOR_USERS,
            "Keep the file as it is. Correct the cause and start again, or restore the backup from before the upgrade.",
            "No. The cause has to go first."),
        C::StoreSchemaNewer => Text(
            "Check whether an older program was started on the store of a newer one.",
            NOTHING_FOR_USERS,
            "Start the newer release, or restore a backup that the older one made.",
            "No. The program and the store have to fit first."),
        C::StoreUnavailable => Text(
            "Check the space on the disk, the rights on the file of the store and the load of the host. With Postgres, check that the database runs and takes connections.",
            "Try again in a minute. Nothing was changed.",
            "Look at the log of the server and at `store.path` or the file of `store.url_file`, and run `openseat-studio check`.",
            "Yes, once the store answers."),
        C::UserDeleted => Text(
            "Check the id. A person who was added again is a new user with a new id.",
            "Use the user that exists now.",
            "Nothing; a deleted user does not come back.",
            "No. The user stays deleted."),
        C::UserIdentityTaken => Text(
            "Check which user has this sign-in name now.",
            "Ask an administrator.",
            "Remove it from the user who has it, if it is the same person, and then link it here.",
            "No. It has to be free first."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AT-ADMN-05-1: every code has an entry with all of its parts. That no
    /// entry is without a code follows from the match.
    #[test]
    fn at_admn_05_1_every_code_has_a_whole_entry() {
        for code in ErrorCode::ALL {
            let entry = code.entry();
            assert_eq!(entry.code, *code);
            for text in [
                &entry.what_happened,
                &entry.likely_cause,
                &entry.user_action,
                &entry.operator_action,
                &entry.retryable,
            ] {
                assert!(text.ends_with('.') && text.len() < 400, "{code}: {text}");
            }
            assert!(
                ["Yes", "No.", "Once"]
                    .iter()
                    .any(|w| entry.retryable.starts_with(w)),
                "{code}"
            );
        }
    }

    /// AT-ADMN-05-2 and AT-ADMN-05-4: what an entry must not do.
    #[test]
    fn at_admn_05_2_an_entry_advises_without_weakening() {
        for code in ErrorCode::ALL {
            let entry = code.entry();
            let user = entry.user_action.to_lowercase();
            for bad in [
                "disable",
                "turn off",
                "allow_insecure",
                "share your",
                "chmod 777",
            ] {
                assert!(!user.contains(bad), "{code}: {user}");
            }
            if code.fault() == crate::Fault::Studio {
                assert!(entry.operator_action.contains("report"), "{code}");
            }
        }
        let internal = ErrorCode::InternalUnexpected.entry();
        assert!(internal.likely_cause.contains("request id"));
        assert!(internal.user_action.contains("request id"));
    }

    /// OPS-06: what the operator has to write, and where, stands in the entry.
    #[test]
    fn a_missing_artefact_is_repaired_from_its_entry() {
        let entry = ErrorCode::OfflineArtefactMissing.entry().operator_action;
        for word in [
            "/etc/openseat-studio/artefacts.toml",
            "[[artefacts]]",
            "digest",
        ] {
            assert!(entry.contains(word), "{word}: {entry}");
        }
    }
}
