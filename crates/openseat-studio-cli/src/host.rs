//! The commands of the server host (CLI-06). They run as the Studio user
//! and no request over the network reaches them.

use crate::client::show;
use crate::output::{Failure, Form, Result, ask, clean, confirm, opt, say, say_json, table};
use openseat_studio_auth::identity::{Accounts, ChildLookup, Clearer};
use openseat_studio_auth::{Auth, By, NewUser};
use openseat_studio_launch::Backends;
use openseat_studio_launch::systemd::HelperClient;
use openseat_studio_server::homes::{Class, Cleanup, Reference, Report};
use openseat_studio_server::lifecycle::DryRun;
use openseat_studio_server::usage::of_person;
use openseat_studio_server::{check, network_evidence, serve};
use openseat_studio_store::model::{IdentityPin, LoginIdentity, User as StoredUser};
use openseat_studio_store::{AnyStore, Store};
use openseat_studio_types::api::{LoginIdentityView, OneTimePassword, PinView, UserView};
use openseat_studio_types::authz::Role;
use openseat_studio_types::config::{Config, check_secret_file};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::id::{LoginIdentityId, UserId};
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::names::{CONFIG_ENV, CONFIG_FILE, HELPER_SOCKET};
use openseat_studio_types::secret::Secret;
use openseat_studio_types::time::{SystemClock, Timestamp};
use openseat_studio_types::usage::{ResourceUse, Unread};
use serde_json::json;
use std::collections::BTreeSet;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod upkeep;

pub use upkeep::{Backup, backup};

#[derive(clap::Args)]
pub struct ConfigFile {
    /// The configuration file.
    #[arg(long, env = CONFIG_ENV, default_value = CONFIG_FILE)]
    pub config: PathBuf,
}

#[derive(clap::Subcommand)]
pub enum Command {
    /// Run the server.
    Serve {
        #[command(flatten)]
        file: ConfigFile,
    },
    /// Say what stands in the way of a working Studio. [check.run]
    Check {
        #[command(flatten)]
        file: ConfigFile,
        /// Also run the probes that need the canary accounts or ask other hosts.
        #[arg(long)]
        probe_external: bool,
        /// What the helper did when root asked. `check` gives it to itself.
        #[arg(long, hide = true, value_parser = root_was)]
        root_was: Option<check::WrongPeer>,
    },
    /// Say what the next pass over the backends would do. [reconcile.dry_run]
    Reconcile {
        #[command(flatten)]
        file: ConfigFile,
        /// Change nothing. This version has no other form.
        #[arg(long, required = true)]
        dry_run: bool,
        /// Only this backend.
        #[arg(long)]
        backend: Option<String>,
    },
    /// Work with the host accounts of users.
    #[command(subcommand)]
    Identity(Identity),
    /// Work with the storage that deleted users left.
    #[command(subcommand)]
    Storage(Storage),
    #[command(flatten)]
    Upkeep(upkeep::Command),
    /// Look up one account for the server.
    #[command(hide = true)]
    ResolveIdentity {
        /// The name of the account.
        name: String,
    },
    /// Run one script of a session type. The server starts this for itself.
    #[command(hide = true, name = openseat_studio_server::script::COMMAND)]
    ScriptWorker,
}

#[derive(clap::Subcommand)]
pub enum Identity {
    /// Forget which account a user has on a backend. [user.pin_clear]
    ClearPin {
        /// The name of the user.
        user: String,
        /// The backend.
        #[arg(long)]
        backend: String,
        /// Why, for the audit log.
        #[arg(long)]
        reason: String,
        #[command(flatten)]
        file: ConfigFile,
    },
}

#[derive(clap::Subcommand)]
pub enum Storage {
    /// Report the storage of deleted users, and remove that of a report. [storage.cleanup]
    #[command(group = clap::ArgGroup::new("act").required(true).multiple(true))]
    Cleanup {
        /// Print the report and its digest. It removes nothing.
        #[arg(long, group = "act", conflicts_with_all = ["confirm", "dismiss"])]
        dry_run: bool,
        /// Do what the report of this digest says. It does not ask again.
        #[arg(long, group = "act", value_name = "DIGEST")]
        confirm: Option<String>,
        /// Close the entry of this deleted user and remove nothing.
        #[arg(long, value_name = "USER_ID", value_parser = UserId::parse, requires_all = ["confirm", "backend"])]
        dismiss: Option<UserId>,
        /// The backend of the entry to close.
        #[arg(long, requires = "dismiss")]
        backend: Option<String>,
        #[command(flatten)]
        file: ConfigFile,
    },
}

#[derive(clap::Subcommand)]
pub enum Backend {
    /// Record what the network test of a Kubernetes cluster showed. [backend.record_network_evidence]
    ///
    /// packaging/kubernetes/network-test.sh runs the test and calls this. A
    /// record counts for 90 days, and as long as the cluster, its version and
    /// its network policies stay the same.
    RecordNetworkEvidence {
        /// The backend.
        backend: String,
        /// The file with the lines of both pods of the test.
        #[arg(long, value_name = "FILE")]
        result: PathBuf,
        /// The network plugin of the cluster and its version, such as
        /// calico/3.31. Without it the command asks.
        #[arg(long, value_name = "NAME/VERSION")]
        cni: Option<String>,
        #[command(flatten)]
        file: ConfigFile,
    },
}

#[derive(clap::Subcommand)]
pub enum User {
    /// Add a user and print a one-time password. [user.create]
    Add {
        /// The name of the new user.
        name: String,
        /// How the user signs in. Without it, with a password of the Studio.
        #[arg(long, value_parser = method, requires = "subject")]
        method: Option<SignInMethod>,
        /// Who the user is for that method.
        #[arg(long, requires = "method")]
        subject: Option<String>,
        /// Make the user an administrator.
        #[arg(long)]
        admin: bool,
        #[command(flatten)]
        file: ConfigFile,
    },
    /// End the sign-ins, tokens and sessions of a user and let no new one in. [user.disable]
    Disable {
        /// The name of the user.
        user: String,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        file: ConfigFile,
    },
    /// Let a disabled user in again. [user.enable]
    Enable {
        /// The name of the user.
        user: String,
        #[command(flatten)]
        file: ConfigFile,
    },
    /// Give a user another way to sign in. [user.link]
    Link {
        /// The name of the user.
        user: String,
        /// The sign-in method.
        #[arg(long, value_parser = method)]
        method: SignInMethod,
        /// Who the user is for that method.
        #[arg(long)]
        subject: String,
        #[command(flatten)]
        file: ConfigFile,
    },
    /// Take a way to sign in from a user. [user.unlink]
    Unlink {
        /// The name of the user.
        user: String,
        /// The id of the way to sign in.
        #[arg(long, value_parser = LoginIdentityId::parse)]
        identity: LoginIdentityId,
        #[command(flatten)]
        file: ConfigFile,
    },
    /// Set the name that is shown for a user. [user.set_display_name]
    SetDisplayName {
        /// The name of the user.
        user: String,
        /// The text. An empty one removes it.
        text: String,
        #[command(flatten)]
        file: ConfigFile,
    },
    /// Give a user a role or take it. [user.role_assign]
    #[command(group = clap::ArgGroup::new("change").required(true))]
    Role {
        /// The name of the user.
        user: String,
        /// The role to give.
        #[arg(long, group = "change", value_name = "ROLE", value_parser = ["administrator"])]
        add: Option<String>,
        /// The role to take.
        #[arg(long, group = "change", value_name = "ROLE", value_parser = ["administrator"])]
        remove: Option<String>,
        #[command(flatten)]
        file: ConfigFile,
    },
    /// End every sign-in of a user. [user.sign_in_sessions_end]
    EndSessions {
        /// The name of the user.
        user: String,
        #[command(flatten)]
        file: ConfigFile,
    },
    /// Set a new one-time password and print it. [user.password_reset]
    ResetPassword {
        /// The name of the user.
        user: String,
        #[command(flatten)]
        file: ConfigFile,
    },
    /// Delete a user whose sessions are gone. [user.delete]
    Delete {
        /// The name of the user.
        user: String,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        file: ConfigFile,
    },
}

fn method(text: &str) -> std::result::Result<SignInMethod, String> {
    serde_json::from_value(text.into()).map_err(|_| "not a sign-in method".to_owned())
}

fn root_was(word: &str) -> std::result::Result<check::WrongPeer, String> {
    match word {
        "refused" => Ok(check::WrongPeer::Refused),
        "answered" => Ok(check::WrongPeer::Answered),
        _ => Err("refused or answered".to_owned()),
    }
}

/// Runs a command.
pub async fn run(command: Command, json: bool) -> Result<()> {
    let form = if json { Form::Json } else { Form::Human };
    // `serve` opens the log itself, as [log] of the configuration says. The
    // other commands speak through what they print.
    match command {
        Command::Serve { file } => serve::run(&file.config).await.map_err(Failure::Local),
        Command::Check {
            file,
            probe_external,
            root_was,
        } => {
            let report = check::run(check::Options {
                config: file.config,
                probe_external,
                wrong_peer: root_was,
            })
            .await;
            match form {
                Form::Json => say_json(&report)?,
                Form::Human => say(&report.text()),
            }
            if report.is_ready() {
                Ok(())
            } else {
                Err(Failure::Reported)
            }
        }
        Command::Reconcile { file, backend, .. } => {
            let run = check::reconcile(&file.config, backend.as_deref()).await;
            let run = run.map_err(Failure::Local)?;
            match form {
                Form::Json => say_json(&run)?,
                Form::Human => say(&dry_run(&run)),
            }
            Ok(())
        }
        Command::Identity(Identity::ClearPin {
            user,
            backend,
            reason,
            file,
        }) => {
            let studio = Studio::open(&file).await?;
            let done = studio.clear_pin(&user, &backend, &reason, form).await;
            studio.opened.close().await;
            done
        }
        Command::Storage(Storage::Cleanup {
            confirm,
            dismiss,
            backend,
            file,
            ..
        }) => {
            let studio = Studio::open(&file).await?;
            let act = confirm.map(|digest| (digest, dismiss.zip(backend)));
            let done = studio.cleanup(act, form).await;
            studio.opened.close().await;
            done
        }
        Command::Upkeep(command) => upkeep::run(command, form).await,
        Command::ScriptWorker => unreachable!("main runs it, before there is a thread"),
        Command::ResolveIdentity { name } => {
            // The name service may block this process. The parent ends it.
            let answer = openseat_studio_auth::identity::lookup_here(&name);
            let text = serde_json::to_string(&answer)
                .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
            say(&text);
            Ok(())
        }
    }
}

/// Runs a command on a backend.
pub async fn backend(command: Backend, json: bool) -> Result<()> {
    let form = if json { Form::Json } else { Form::Human };
    let Backend::RecordNetworkEvidence {
        backend,
        result,
        cni,
        file,
    } = command;
    let lines = result_file(&result)?;
    let cni = match cni {
        Some(cni) => cni,
        None => ask("The network plugin of the cluster as NAME/VERSION", "--cni")?,
    };
    let studio = Studio::open(&file).await?;
    let done = studio.record_evidence(&backend, &lines, &cni, form).await;
    studio.opened.close().await;
    done
}

/// The most bytes of the result of a network test. Two lines have far less.
const RESULT: u64 = 1024 * 1024;

fn result_file(file: &Path) -> Result<String> {
    let failed = |why: String| Failure::usage(format!("{}: {why}", file.display()));
    let open = std::fs::File::open(file).map_err(|e| failed(e.to_string()))?;
    let mut text = String::new();
    let read = open.take(RESULT + 1).read_to_string(&mut text);
    match read {
        Err(error) => Err(failed(error.to_string())),
        Ok(_) if text.len() as u64 > RESULT => Err(failed(
            "it is too long for the result of a network test".into(),
        )),
        Ok(_) => Ok(text),
    }
}

/// A dry run for a person.
fn dry_run(run: &DryRun) -> String {
    let mut parts = Vec::new();
    for backend in &run.backends {
        let mut text = format!("backend {}, at {}", clean(&backend.backend), run.taken_at);
        if let Some(note) = &backend.note {
            text.push_str(&format!("\n{}", clean(note)));
        }
        if backend.listing_complete {
            text.push_str(&format!(
                "\n{} findings, {} objects of another installation",
                backend.findings.len(),
                backend.counts.foreign
            ));
        }
        if !backend.findings.is_empty() {
            let rows: Vec<Vec<String>> = backend
                .findings
                .iter()
                .map(|f| {
                    vec![
                        show::word(&f.class),
                        opt(f.session),
                        opt(f.object.as_ref()),
                        f.action.to_owned(),
                        f.why.clone(),
                    ]
                })
                .collect();
            let headers = ["CLASS", "SESSION", "OBJECT", "ACTION", "WHY"];
            text.push_str(&format!("\n{}", table(&headers, &rows)));
        }
        parts.push(text);
    }
    parts.join("\n\n")
}

/// The report about the storage of deleted users for a person.
fn homes(report: &Report) -> String {
    let count = report.candidates.len();
    let mut text = format!("{count} entries about the storage of deleted users");
    for backend in &report.not_seen {
        text.push_str(&format!(
            "\nthe backend {} did not answer: more can be there",
            clean(backend)
        ));
    }
    for one in &report.candidates {
        let last = one.last_session.as_ref().map_or_else(
            || "none recorded".to_owned(),
            |s| format!("{}, ended {}", s.id, opt(s.ended_at)),
        );
        let used: Vec<String> = one
            .references
            .iter()
            .map(|r| match r {
                Reference::Session(id) => format!("session {id}"),
                Reference::User(id) => format!("user {id}"),
                Reference::DeletedUser(id) => format!("deleted user {id}"),
                Reference::Pod(name) => format!("pod {name}"),
            })
            .collect();
        let mut row = |name: &str, value: String| {
            text.push_str(&format!("\n  {name:<13} {}", clean(&value)));
        };
        row(
            "user",
            format!("{} {}", one.user, opt(one.user_name.as_ref())),
        );
        row("backend", one.backend.clone());
        row("class", opt(one.class.map(Class::as_str)));
        row("object", opt(one.object.as_ref()));
        if let Some(volume) = &one.volume {
            row("volume", volume.clone());
        }
        row("uid", opt(one.uid));
        row("size", one.size.clone());
        row("last session", last);
        row("deleted", opt(one.deleted_at));
        row("not before", opt(one.grace_until));
        row(
            "in use by",
            if used.is_empty() {
                "nothing".to_owned()
            } else {
                used.join(", ")
            },
        );
        row("action", one.action.as_str().to_owned());
        if let Some(why) = &one.why {
            row("why", why.clone());
        }
    }
    text
}

/// The configuration of a command that opens the store.
fn configured(file: &ConfigFile) -> Result<Config> {
    let config = Config::load(&file.config).map_err(Failure::Local)?;
    if let Some(file) = &config.store.url_file {
        check_secret_file("store.url_file", file, rustix::process::geteuid().as_raw())?;
    }
    Ok(config)
}

/// Refuses a command that changes the store of another account: files of
/// another owner beside the store would shut out the server. For a command
/// that makes the store the owner of its directory counts.
fn owned_by_this_account(config: &Config, makes: bool) -> Result<()> {
    if config.store.url_file.is_some() {
        return Ok(());
    }
    let path = config.store.path.as_path();
    let place = match path.parent() {
        Some(parent) if makes && !path.exists() => parent,
        _ => path,
    };
    match std::fs::metadata(place).map(|m| m.uid()) {
        Ok(owner) if owner != rustix::process::geteuid().as_raw() => Err(Failure::usage(format!(
            "run this command as the account that owns {} (uid {owner}), which is that of the server",
            place.display()
        ))),
        _ => Ok(()),
    }
}

/// The store of this host, beside a server that may run.
struct Studio {
    config: Arc<Config>,
    auth: Auth,
    store: Arc<dyn Store>,
    opened: AnyStore,
}

impl Studio {
    async fn open(file: &ConfigFile) -> Result<Self> {
        let config = configured(file)?;
        owned_by_this_account(&config, false)?;
        let opened = AnyStore::open_beside(&config.store).await?;
        let store = opened.shared();
        let config = Arc::new(config);
        Ok(Self {
            auth: Auth::new(config.clone(), store.clone(), Arc::new(SystemClock)),
            config,
            store,
            opened,
        })
    }

    /// The cleanup of the storage of deleted users: the report without a digest,
    /// and with one its removals, or the end of one entry.
    async fn cleanup(
        &self,
        act: Option<(String, Option<(UserId, String)>)>,
        form: Form,
    ) -> Result<()> {
        let (config, clock) = (self.config.clone(), Arc::new(SystemClock));
        let lookup = Arc::new(ChildLookup {
            program: std::env::current_exe().unwrap_or_default(),
            timeout: config.identity.lookup_timeout.std(),
        });
        let installation = self.store.installation_id().await?;
        let evidence = network_evidence::of(Some(self.store.clone()));
        let backends = Backends::from_config(&config, installation, HELPER_SOCKET.into(), evidence);
        let helper = HelperClient::new(HELPER_SOCKET.into());
        let store = self.store.clone();
        let cleanup = Cleanup::new(config, store, clock, lookup, backends, &helper).await;
        let Some((digest, dismissed)) = act else {
            let report = cleanup.dry_run().await?;
            let digest = report.digest()?;
            match form {
                Form::Json => say_json(&json!({"report": report, "digest": digest}))?,
                Form::Human => say(&format!("{}\n\nreport digest: {digest}", homes(&report))),
            }
            return Ok(());
        };
        if let Some((user, backend)) = dismissed {
            cleanup.dismiss(user, &backend, &digest).await?;
            done(
                form,
                &format!("closed the entry of {user} on {backend}; nothing was removed"),
            );
            return Ok(());
        }
        let report = cleanup.confirmed(&digest).await?;
        if form == Form::Human {
            // Each object is named before the first of them goes.
            say(&format!("{}\n", homes(&report)));
        }
        let results = cleanup.remove(&report).await?;
        match form {
            Form::Json => say_json(&json!({"report": report, "results": results}))?,
            Form::Human => {
                for one in &results {
                    let what = opt(one.object.as_ref());
                    let mut result = if one.removed { "gone" } else { "not removed" }.to_owned();
                    if let Some(why) = &one.why {
                        result.push_str(&format!(": {why}"));
                    }
                    let line = format!("{} on {}, {what}: {result}", one.user, one.backend);
                    say(&clean(&line));
                }
            }
        }
        // What the report said would stay is no failure.
        if results.iter().any(|r| r.was_tried && !r.removed) {
            return Err(Failure::Reported);
        }
        Ok(())
    }

    /// Keeps the result of a network test, with what the cluster is now.
    async fn record_evidence(
        &self,
        backend: &str,
        lines: &str,
        cni: &str,
        form: Form,
    ) -> Result<()> {
        let installation = self.store.installation_id().await?;
        let evidence = network_evidence::of(Some(self.store.clone()));
        let helper = HELPER_SOCKET.into();
        let backends = Backends::from_config(&self.config, installation, helper, evidence);
        let mut clusters = backends.kubernetes();
        let Some((_, launcher)) = clusters.find(|(name, _)| *name == backend) else {
            let what = "The configuration has no backend of this name and of the kind kubernetes.";
            return Err(Error::new(ErrorCode::ConfigBadValue, what).into());
        };
        let store = self.store.as_ref();
        let kept = network_evidence::record(store, &SystemClock, launcher, lines, cni).await?;
        match (form, &kept.failure) {
            (Form::Json, _) => say_json(&kept)?,
            (Form::Human, None) => say(&clean(&format!(
                "recorded for {backend}: the cluster enforces the network policies; \
                 openseat-studio check --probe-external tells what else counts"
            ))),
            (Form::Human, Some(why)) => say(&clean(&format!(
                "recorded for {backend}: the cluster does NOT enforce the network policies ({why}), \
                 so no session starts there"
            ))),
        }
        Ok(())
    }

    /// Clears a pin. The right to the store is the right to do it (DL-083).
    async fn clear_pin(&self, name: &str, backend: &str, reason: &str, form: Form) -> Result<()> {
        let (user, mut pins) = self.find(name).await?;
        // Nothing is looked up here: the next start does that.
        let lookup = ChildLookup {
            program: PathBuf::new(),
            timeout: self.config.identity.lookup_timeout.std(),
        };
        let accounts = Accounts::new(
            self.config.clone(),
            self.store.clone(),
            Arc::new(SystemClock),
            Arc::new(lookup),
        );
        accounts
            .clear_pin(Clearer::Command, user, backend, reason, None)
            .await?;
        pins.retain(|pin| pin.backend != backend);
        self.show(self.auth.present(user).await?, pins, form).await
    }

    /// Finds the user of a change, with the pins, which the change leaves as
    /// they are. They are read before it, so that a change that is made does
    /// not end in a failure to show it.
    async fn find(&self, name: &str) -> Result<(UserId, Vec<IdentityPin>)> {
        let user = self.auth.user_named(name).await?.id;
        Ok((user, self.store.pins(user).await?))
    }

    /// A user in the form of the API.
    async fn view(&self, user: StoredUser, pins: Vec<IdentityPin>) -> Result<UserView> {
        let identities = self.store.login_identities(user.id).await?;
        // The server measures, and this command does not ask it. So it names
        // what runs and gives no number.
        let used = of_person(&*self.store, user.id, |session| {
            ResourceUse::unknown(session.spec.backend.clone(), Unread::NotSampled)
        })
        .await?;
        let mut roles = BTreeSet::from([Role::User]);
        if user.administrator {
            roles.insert(Role::Administrator);
        }
        let identity = |i: LoginIdentity| LoginIdentityView {
            id: i.id,
            method: i.method,
            account_key: i.account_key,
        };
        let pin = |p: IdentityPin| PinView {
            backend: p.backend,
            uid: p.account.uid,
            gid: p.account.gid,
            name: p.account.name,
            source: p.source,
            pinned_at: p.pinned_at,
        };
        Ok(UserView {
            id: user.id,
            name: user.name,
            display_name: user.display_name,
            disabled_at: user.disabled_at,
            roles,
            created_at: user.created_at,
            login_identities: identities.into_iter().map(identity).collect(),
            identity_pins: pins.into_iter().map(pin).collect(),
            resource_use: Some(used),
        })
    }

    async fn show(&self, user: StoredUser, pins: Vec<IdentityPin>, form: Form) -> Result<()> {
        let view = self.view(user, pins).await?;
        match form {
            Form::Json => say_json(&view)?,
            Form::Human => say(&show::user(&view)),
        }
        Ok(())
    }
}

/// Prints a one-time password, the only time that anybody can read it.
fn show_once(user: UserView, (password, ends): (Secret, Timestamp), form: Form) -> Result<()> {
    match form {
        Form::Json => say_json(&OneTimePassword {
            user,
            one_time_password: password,
            one_time_expires_at: ends,
        })?,
        Form::Human => say(&format!(
            "{}\none-time password, shown only now and valid until {ends}: {}",
            show::user(&user),
            password.expose()
        )),
    }
    Ok(())
}

/// Runs the part of the command `user` that changes something. The events of
/// it say that a command made the change.
pub async fn user(command: User, json: bool) -> Result<()> {
    let form = if json { Form::Json } else { Form::Human };
    let file = match &command {
        User::Add { file, .. }
        | User::Disable { file, .. }
        | User::Enable { file, .. }
        | User::Link { file, .. }
        | User::Unlink { file, .. }
        | User::SetDisplayName { file, .. }
        | User::Role { file, .. }
        | User::EndSessions { file, .. }
        | User::ResetPassword { file, .. }
        | User::Delete { file, .. } => file,
    };
    match &command {
        User::Disable { user, yes, .. } => {
            confirm(&format!("Disable the user {user}"), &[user], *yes)?;
        }
        User::Delete { user, yes, .. } => {
            confirm(&format!("Delete the user {user}"), &[user], *yes)?;
        }
        _ => {}
    }
    let studio = Studio::open(file).await?;
    let done = change(&studio, command, form).await;
    studio.opened.close().await;
    done
}

/// An answer that has no body in the API: a line for a person, and nothing
/// for a program.
fn done(form: Form, text: &str) {
    if form == Form::Human {
        say(&clean(text));
    }
}

async fn change(studio: &Studio, command: User, form: Form) -> Result<()> {
    let auth = &studio.auth;
    let by = By::command();
    // For an answer without the user no pins are read.
    let id = async |name: &str| auth.user_named(name).await.map(|u| u.id);
    match command {
        User::Add {
            name,
            method,
            subject,
            admin,
            ..
        } => {
            let mut new = NewUser::local(&name);
            new.administrator = admin;
            if let (Some(method), Some(subject)) = (method, subject) {
                new.method = method;
                new.account_key = subject;
            }
            let made = auth.create_user(new, by).await?;
            let view = studio.view(made.user, Vec::new()).await?;
            match made.one_time {
                Some(password) => show_once(view, password, form)?,
                None if form == Form::Json => say_json(&view)?,
                None => say(&show::user(&view)),
            }
            Ok(())
        }
        User::Disable { user, .. } => {
            let (user, pins) = studio.find(&user).await?;
            let user = auth.disable_user(user, by).await?;
            studio.show(user, pins, form).await
        }
        User::Enable { user, .. } => {
            let (user, pins) = studio.find(&user).await?;
            let user = auth.enable_user(user, by).await?;
            studio.show(user, pins, form).await
        }
        User::Link {
            user,
            method,
            subject,
            ..
        } => {
            let (user, pins) = studio.find(&user).await?;
            auth.link_identity(user, method, subject, by).await?;
            studio.show(auth.present(user).await?, pins, form).await
        }
        User::Unlink { user, identity, .. } => {
            auth.unlink_identity(id(&user).await?, identity, by).await?;
            done(form, &format!("{user} no longer signs in with {identity}"));
            Ok(())
        }
        User::SetDisplayName { user, text, .. } => {
            let (user, pins) = studio.find(&user).await?;
            let user = auth.set_display_name(user, Some(text), None, by).await?;
            studio.show(user, pins, form).await
        }
        User::Role { user, add, .. } => {
            let (user, pins) = studio.find(&user).await?;
            let user = auth.set_administrator(user, add.is_some(), by).await?;
            studio.show(user, pins, form).await
        }
        User::EndSessions { user, .. } => {
            let ended = auth.end_sign_ins(id(&user).await?, by).await?;
            done(form, &format!("ended {ended} sign-ins of {user}"));
            Ok(())
        }
        User::ResetPassword { user, .. } => {
            let (user, pins) = studio.find(&user).await?;
            // The user is the same before and after.
            let view = studio.view(auth.present(user).await?, pins).await?;
            show_once(view, auth.reset_password(user, by).await?, form)
        }
        User::Delete { user, .. } => {
            let left = auth.delete_user(id(&user).await?, by).await?;
            let home = if left.home_cleanup.is_empty() {
                "no home is left".to_owned()
            } else {
                format!(
                    "the home stays; `storage cleanup` can remove it from {}",
                    left.home_cleanup_deadline
                )
            };
            done(form, &format!("deleted {user}; {home}"));
            Ok(())
        }
    }
}
