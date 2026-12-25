//! `openseat-studio` (part 72).

mod client;
#[cfg(feature = "server")]
mod host;

use clap::Parser;
use openseat_studio_types::error::{Error, ErrorCode};
use std::process::ExitCode;

/// Development sessions on your own infrastructure.
#[derive(Parser)]
#[command(name = "openseat-studio", version)]
struct Args {
    #[command(flatten)]
    options: client::Options,
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    #[cfg(feature = "server")]
    #[command(flatten)]
    Host(host::Command),
    #[command(flatten)]
    Client(client::Command),
}

/// The exit status of a refusal (CLI-04). The client uses 4 where it reaches
/// no server, and `clap` uses 2.
fn status(error: &Error) -> u8 {
    if error.code == ErrorCode::AccessDenied || error.code.as_str().starts_with("auth.") {
        3
    } else {
        1
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let outcome = runtime.block_on(async {
        match args.command {
            #[cfg(feature = "server")]
            Command::Host(command) => {
                if args.options.names_a_server() {
                    use clap::CommandFactory;
                    Args::command()
                        .error(
                            clap::error::ErrorKind::ArgumentConflict,
                            "a command of this host takes no server address",
                        )
                        .exit();
                }
                host::run(command).await
            }
            Command::Client(command) => client::run(command, &args.options)
                .await
                .map_err(|e| vec![e]),
        }
    });
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(errors) => {
            for error in &errors {
                eprintln!("error: {}: {}", error.code, error.message);
                eprintln!("See: openseat-studio error explain {}", error.code);
            }
            ExitCode::from(errors.first().map_or(1, status))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_commands_are_well_formed() {
        Args::command().debug_assert();
    }

    #[test]
    fn a_refusal_has_the_status_of_its_kind() {
        assert_eq!(status(&Error::of(ErrorCode::AccessDenied)), 3);
        assert_eq!(status(&Error::of(ErrorCode::AuthInvalidToken)), 3);
        assert_eq!(status(&Error::of(ErrorCode::SessionLimitReached)), 1);
    }
}
