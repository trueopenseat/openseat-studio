//! The server of the socket: one connection, one request, one reply. The peer
//! is checked before a byte of the request is read (HLPR-01).

use crate::Helper;
use openseat_studio_types::error::{Error, Result};
use std::sync::Arc;
use tokio::net::UnixListener;

/// Serves until the process is asked to end, and lets what runs finish.
pub async fn serve(listener: UnixListener, helper: Arc<Helper>) -> Result<()> {
    let _ = (listener, helper);
    Err(Error::unfinished("The socket of the helper"))
}
