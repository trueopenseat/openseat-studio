//! The commands of the server host (CLI-06). They run as the Studio user
//! and no request over the network reaches them.

use crate::output::{Failure, Form, Result, confirm, say, say_json};
use openseat_studio_server::{check, serve};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::id::LoginIdentityId;
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::names::{CONFIG_ENV, CONFIG_FILE};
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct ConfigFile {
    /// The configuration file.
    #[arg(long, env = CONFIG_ENV, default_value = CONFIG_FILE)]
    config: PathBuf,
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
    /// Look up one account for the server.
    #[command(hide = true)]
    ResolveIdentity {
        /// The name of the account.
        name: String,
    },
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
pub enum User {
    /// Add a user and print a one-time password. [user.create]
    Add {
        /// The name of the new user.
        name: String,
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
        } => {
            let report = check::run(check::Options {
                config: file.config,
                probe_external,
                wrong_peer: None,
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
        Command::Reconcile { .. } => Err(Error::unfinished("The command reconcile").into()),
        Command::Identity(Identity::ClearPin { .. }) => {
            Err(Error::unfinished("The command identity clear-pin").into())
        }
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

/// Runs the part of the command `user` that changes something.
pub async fn user(command: User, _json: bool) -> Result<()> {
    if let User::Disable { user, yes, .. } = &command {
        confirm(&format!("Disable the user {user}"), &[user], *yes)?;
    }
    if let User::Delete { user, yes, .. } = &command {
        confirm(&format!("Delete the user {user}"), &[user], *yes)?;
    }
    Err(Error::unfinished("The commands that change a user").into())
}
