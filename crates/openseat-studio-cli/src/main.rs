//! `openseat-studio` (part 72).

#[cfg(feature = "server")]
mod as_server;
mod client;
#[cfg(feature = "server")]
mod host;
mod output;

#[cfg(any(feature = "server", test))]
use clap::CommandFactory;
use clap::Parser;
use output::Result;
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
    /// Work with users.
    #[command(subcommand)]
    User(User),
    /// Keep the state of the Studio.
    #[command(subcommand)]
    Backup(Backup),
    /// See the backends that you can use, and work with one on its host.
    #[command(subcommand)]
    Backend(Backend),
}

/// The same as `user`: the status is read from the server, and a backup is
/// made on its host.
#[derive(clap::Subcommand)]
enum Backup {
    #[command(flatten)]
    Client(client::Backup),
    #[cfg(feature = "server")]
    #[command(flatten)]
    Host(host::Backup),
}

/// `backend` is of two kinds too.
#[derive(clap::Subcommand)]
enum Backend {
    #[command(flatten)]
    Client(client::ListBackends),
    #[cfg(feature = "server")]
    #[command(flatten)]
    Host(host::Backend),
}

/// `user` is one command of two kinds: what reads asks the server, and what
/// changes runs on its host.
#[derive(clap::Subcommand)]
enum User {
    #[command(flatten)]
    Client(client::User),
    #[cfg(feature = "server")]
    #[command(flatten)]
    Host(host::User),
}

/// Refuses the options that name a server for a command of this host, which
/// must not read as though it acted on the Studio of that address.
#[cfg(feature = "server")]
fn of_this_host(options: &client::Options) {
    if options.names_a_server() {
        Args::command()
            .error(
                clap::error::ErrorKind::ArgumentConflict,
                "a command of the server host takes no --server and no --profile",
            )
            .exit();
    }
}

async fn run(args: Args) -> Result<()> {
    let options = &args.options;
    match args.command {
        #[cfg(feature = "server")]
        Command::Host(command) => {
            of_this_host(options);
            host::run(command, options.json()).await
        }
        #[cfg(feature = "server")]
        Command::User(User::Host(command)) => {
            of_this_host(options);
            host::user(command, options.json()).await
        }
        #[cfg(feature = "server")]
        Command::Backup(Backup::Host(command)) => {
            of_this_host(options);
            host::backup(command, options.json()).await
        }
        Command::Backup(Backup::Client(command)) => client::backup(command, options).await,
        #[cfg(feature = "server")]
        Command::Backend(Backend::Host(command)) => {
            of_this_host(options);
            host::backend(command, options.json()).await
        }
        Command::Backend(Backend::Client(command)) => client::backend(command, options).await,
        Command::User(User::Client(command)) => client::user(command, options).await,
        Command::Client(command) => client::run(command, options).await,
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    let as_json = args.options.json();
    #[cfg(feature = "server")]
    if let Command::Host(host::Command::ScriptWorker) = &args.command {
        return openseat_studio_server::script::worker::run();
    }
    #[cfg(feature = "server")]
    if let Command::Host(host::Command::Check {
        file,
        probe_external,
        ..
    }) = &args.command
        && let Err(failure) = as_server::go_on(&file.config, *probe_external, as_json)
    {
        failure.print(as_json);
        return ExitCode::from(failure.status());
    }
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
    let status = match runtime.block_on(run(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            failure.print(as_json);
            ExitCode::from(failure.status())
        }
    };
    // Its drop would wait without end for a file that another program holds.
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::ops;
    use std::collections::BTreeSet;

    #[test]
    fn the_commands_are_well_formed() {
        Args::command().debug_assert();
    }

    /// The ids in brackets in the help of the commands below one.
    fn ids(command: &clap::Command, found: &mut BTreeSet<String>) {
        for sub in command.get_subcommands() {
            if sub.has_subcommands() {
                ids(sub, found);
                continue;
            }
            let about = sub.get_about().map(ToString::to_string).unwrap_or_default();
            let id = about
                .rsplit_once('[')
                .map(|(_, id)| id.trim_end_matches(']'));
            match id {
                // One command can be two operations.
                Some(ids) => found.extend(ids.split(", ").map(str::to_owned)),
                // A command that is no operation: the server itself, and the
                // children that look an account up and run a script.
                None => assert!(
                    ["serve", "resolve-identity", "script-worker"].contains(&sub.get_name()),
                    "{} names no operation",
                    sub.get_name()
                ),
            }
        }
    }

    /// AT-INTF-05-1: every operation of the stage has a command, and no
    /// command stands for something else.
    #[test]
    fn commands_and_operations_are_the_same_list() {
        let mut found = BTreeSet::new();
        ids(&Args::command(), &mut found);
        let host_only = |id: &str| {
            let reads = ["user.list", "user.get"];
            id.starts_with("user.") && !reads.contains(&id)
                || [
                    "reconcile.dry_run",
                    "check.run",
                    "backend.record_network_evidence",
                    "backup.create",
                    "restore.dry_run",
                    "restore.apply",
                    "upgrade.prepare",
                ]
                .contains(&id)
        };
        let expected: BTreeSet<String> = ops::current()
            .map(|o| o.id)
            // A password is typed into a browser and nowhere else.
            .filter(|id| *id != "password.change")
            .filter(|id| cfg!(feature = "server") || !host_only(id))
            .map(str::to_owned)
            .collect();
        assert_eq!(found, expected);
    }

    /// No option and no argument takes a secret.
    #[test]
    fn no_argument_is_a_secret() {
        fn walk(command: &clap::Command) {
            for argument in command.get_arguments() {
                let id = argument.get_id().as_str();
                for word in ["password", "secret", "token"] {
                    assert!(!id.contains(word), "{} {id}", command.get_name());
                }
            }
            command.get_subcommands().for_each(walk);
        }
        walk(&Args::command());
    }
}
