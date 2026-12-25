//! What a person can start: the presets, types, profiles and backends that
//! are offered to them, and the resolution of a start (parts 50 and 52).

use openseat_studio_auth::Admitted;
use openseat_studio_launch::Backends;
use openseat_studio_types::api::{
    BackendView, PresetView, ProfileView, SessionTypeView, StartSession,
};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::session::SessionSpec;

/// What is offered to one person.
#[derive(Clone, Debug)]
pub struct Offer {
    /// The presets.
    pub presets: Vec<PresetView>,
    /// The session types.
    pub session_types: Vec<SessionTypeView>,
    /// The profiles.
    pub profiles: Vec<ProfileView>,
    /// The backends, the default of the person first.
    pub backends: Vec<BackendView>,
}

/// What is offered to a person now.
pub async fn offer(config: &Config, backends: &Backends, who: &Admitted) -> Result<Offer> {
    let _ = (config, backends, who);
    Err(Error::unfinished("The catalogue"))
}

/// Resolves the defaults of a start and checks it in the order of SOPS-01,
/// up to the account. The names in the answer are the ones that are stored.
pub async fn resolve(
    config: &Config,
    backends: &Backends,
    who: &Admitted,
    request: &StartSession,
) -> Result<SessionSpec> {
    let _ = (config, backends, who, request);
    Err(Error::unfinished("The resolution of a start"))
}
