//! The PAM broker (SIGN-04). Stage 1 installs it and its answer to a ping;
//! the sign-in with a host account uses it in stage 2.
//!
//! [`check_password`] is the seam to PAM. The crate `nonstick` stands in the
//! workspace table, and the package that writes the function adds it here
//! with the PAM headers of the build host.

#![warn(missing_docs)]

use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::pamd::{Authenticated, Config};
use openseat_studio_types::secret::Secret;
use std::sync::Arc;
use tokio::net::UnixListener;

/// Serves the socket: root may ask for a ping, and the peer of the
/// configuration for everything.
pub async fn serve(listener: UnixListener, config: Arc<Config>) -> Result<()> {
    let _ = (listener, config);
    Err(Error::unfinished("The socket of the PAM broker"))
}

/// Asks PAM about one password. It blocks and runs code of modules, so it
/// belongs in a child process.
pub fn check_password(
    user: &str,
    password: &Secret,
    client_address: &str,
    config: &Config,
) -> Result<Authenticated> {
    let _ = (user, password, client_address, config);
    Err(Error::unfinished("The password check of PAM"))
}
