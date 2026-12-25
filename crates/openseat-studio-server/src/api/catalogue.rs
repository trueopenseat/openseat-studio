//! What can be started, and the descriptions of errors and of the API.

use super::{Answer, Call};
use crate::App;
use openseat_studio_types::error::{Error, Result};

/// Answers an operation of this area.
pub async fn answer(app: &App, call: Call) -> Result<Answer> {
    let _ = app;
    Err(Error::unfinished(&format!(
        "The operation {}",
        call.operation.id
    )))
}
