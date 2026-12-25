//! The commands of the server host.

use openseat_studio_server::{check, serve};
use openseat_studio_types::error::{Error, ErrorCode};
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
    /// Say what stands in the way of a working Studio.
    Check {
        #[command(flatten)]
        file: ConfigFile,
        /// Also try the protections of the backends with the canary accounts.
        #[arg(long)]
        canary: bool,
    },
    /// Look up one account for the server.
    #[command(hide = true)]
    ResolveIdentity {
        /// The name of the account.
        name: String,
    },
}

/// Runs a command.
pub async fn run(command: Command) -> Result<(), Vec<Error>> {
    // `serve` opens the log itself, as [log] of the configuration says. The
    // other commands speak through what they print.
    match command {
        Command::Serve { file } => serve::run(&file.config).await,
        Command::Check { file, canary } => {
            let results = check::run(check::Options {
                config: file.config,
                canary,
            })
            .await;
            let results = results.map_err(|e| vec![e])?;
            println!(
                "{}",
                serde_json::to_string_pretty(&results)
                    .map_err(|_| vec![Error::of(ErrorCode::InternalUnexpected)])?
            );
            Ok(())
        }
        Command::ResolveIdentity { name } => {
            // The name service may block this process. The parent ends it.
            let answer = openseat_studio_auth::identity::lookup_here(&name);
            println!(
                "{}",
                serde_json::to_string(&answer)
                    .map_err(|_| vec![Error::of(ErrorCode::InternalUnexpected)])?
            );
            Ok(())
        }
    }
}
