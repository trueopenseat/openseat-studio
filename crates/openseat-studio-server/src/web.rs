//! The pages (part 70): server-rendered HTML that works without a script.

use crate::App;
use axum::Router;

/// The routes of the pages. They stand beside the routes of the API and
/// never under `/api/`.
pub fn routes() -> Router<App> {
    Router::new()
}
