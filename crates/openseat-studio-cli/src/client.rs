//! The commands that ask a server over its API.

use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::names::SERVER_ENV;

/// The options of every client command.
#[derive(clap::Args)]
pub struct Options {
    /// The address of the server.
    #[arg(long, global = true, value_name = "URL")]
    server: Option<String>,
    /// Print the answer of the API unchanged.
    #[arg(long, global = true)]
    json: bool,
}

impl Options {
    /// Whether the command line names a server.
    #[cfg(feature = "server")]
    pub const fn names_a_server(&self) -> bool {
        self.server.is_some()
    }

    fn server(&self) -> Option<String> {
        self.server
            .clone()
            .or_else(|| std::env::var(SERVER_ENV).ok())
    }
}

#[derive(clap::Subcommand)]
pub enum Command {
    /// Sign in with a browser and keep a token for this computer.
    Login,
    /// Revoke the token of this computer.
    Logout,
    /// Show who you are.
    Whoami,
    /// Work with sessions.
    #[command(subcommand)]
    Session(Session),
}

#[derive(clap::Subcommand)]
pub enum Session {
    /// List your sessions.
    List,
    /// Show one session.
    Get {
        /// The id of the session.
        id: SessionId,
    },
}

/// Runs a command.
pub async fn run(command: Command, options: &Options) -> Result<()> {
    let _ = (options.server(), options.json);
    let name = match command {
        Command::Login => "login",
        Command::Logout => "logout",
        Command::Whoami => "whoami",
        Command::Session(Session::List) => "session list",
        Command::Session(Session::Get { id }) => {
            let _ = id;
            "session get"
        }
    };
    Err(Error::unfinished(&format!("The command {name}")))
}
