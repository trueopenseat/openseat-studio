//! The files of the pages. They are part of the program and are served from
//! the Studio itself, so a page needs nothing from outside. The address has
//! the hash of the content: it can be kept for ever, and a new build has new
//! addresses.

use axum::response::{IntoResponse, Response};
use http::header;
use openseat_studio_types::secret::SecretHash;
use std::sync::OnceLock;

pub struct Asset {
    name: &'static str,
    ending: &'static str,
    kind: &'static str,
    content: &'static str,
    path: OnceLock<String>,
}

impl Asset {
    const fn new(
        name: &'static str,
        ending: &'static str,
        kind: &'static str,
        content: &'static str,
    ) -> Self {
        Self {
            name,
            ending,
            kind,
            content,
            path: OnceLock::new(),
        }
    }

    pub fn path(&self) -> &str {
        self.path.get_or_init(|| {
            let hash = SecretHash::of(self.content).to_hex();
            format!("/assets/{}.{}.{}", self.name, &hash[..16], self.ending)
        })
    }
}

const CSS: &str = "text/css; charset=utf-8";
pub static TOKENS: Asset = Asset::new("tokens", "css", CSS, include_str!("static/tokens.css"));
pub static STYLES: Asset = Asset::new("studio", "css", CSS, include_str!("static/studio.css"));
pub static SCRIPT: Asset = Asset::new(
    "studio",
    "js",
    "text/javascript; charset=utf-8",
    include_str!("static/studio.js"),
);
pub static ICON: Asset = Asset::new(
    "icon",
    "svg",
    "image/svg+xml",
    include_str!("static/icon.svg"),
);

/// The file of an address, and `None` for an address that names none.
pub fn serve(path: &str) -> Option<Response> {
    let asset = [&TOKENS, &STYLES, &SCRIPT, &ICON]
        .into_iter()
        .find(|asset| asset.path() == path)?;
    let headers = [
        (header::CONTENT_TYPE, asset.kind),
        (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
    ];
    Some((headers, asset.content).into_response())
}
