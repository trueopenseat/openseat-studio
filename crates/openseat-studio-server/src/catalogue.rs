//! What a person can start: the presets, types, profiles and backends that
//! are offered to them, and the resolution of a start (parts 50 and 52).
//!
//! The configuration and the definitions are read once. What is installed on
//! the host is a fact that changes, so [`products`] looks again when a file
//! of the product changed.

pub mod mirror;
pub mod offline;
pub mod operator;
pub mod products;

use crate::lifecycle::Limits;
use crate::script::{self, Scripts, Workers};
use offline::Inventory;
use openseat_studio_auth::identity::source_of;
use openseat_studio_types::api::{
    BackendView, PresetView, ProfileView, SessionTypeView, StartSession,
};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::authz::Caller;
use openseat_studio_types::catalogue::{Preset, ResourceProfile};
use openseat_studio_types::config::{Backend, Config};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::image::ImageRef;
use openseat_studio_types::kubernetes::pod;
use openseat_studio_types::launcher::{
    BackendKind, HomeSpec, Plan, Protection, protection_missing,
};
use openseat_studio_types::names::{self, ARTEFACTS_FILE};
use openseat_studio_types::offline::OfflineStatus;
use openseat_studio_types::policy::{Fact, Facts};
use openseat_studio_types::scripted::{Context, Returned};
use openseat_studio_types::session::{Environment, SessionSpec};
use openseat_studio_types::session_type::{
    BUILT_IN, CONTRACT_ONLY, DEFINITIONS_DIR, Definition, Idle, ListenerForm, Resolution, Signal,
    gallery_value, host_local_state, is_defined,
};
use openseat_studio_types::time::Timestamp;
use operator::{Folder, Found, Own, Script};
use products::{Installed, Products};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

/// The facts about a person that presets and backends are offered by. The
/// administrator role admits to nothing by itself.
#[derive(Clone, Copy, Debug)]
pub struct Person<'a> {
    /// The sign-in name.
    pub name: &'a str,
    /// The groups of the last sign-in.
    pub groups: &'a [String],
    /// Whether the person holds the administrator role now.
    pub administrator: bool,
}

impl Person<'_> {
    /// The roles that the person holds now, sorted.
    #[must_use]
    pub fn roles(&self) -> Vec<String> {
        let all = [(self.administrator, "administrator"), (true, "user")];
        let held = all.into_iter().filter(|(holds, _)| *holds);
        held.map(|(_, role)| role.to_owned()).collect()
    }
}

impl<'a> From<&'a Caller> for Person<'a> {
    fn from(caller: &'a Caller) -> Self {
        Self {
            name: &caller.name,
            groups: &caller.groups,
            administrator: caller.administrator,
        }
    }
}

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

/// The names of a start with the defaults of its preset, for its audit event.
/// A name that cannot be told is absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Named {
    /// The session type.
    pub session_type: Option<String>,
    /// The preset.
    pub preset: String,
    /// The resource profile.
    pub resource_profile: Option<String>,
}

/// What the configuration and the definition add to a launch request.
#[derive(Clone, Debug, PartialEq)]
pub struct Launch {
    /// The base of the preset.
    pub base: String,
    /// The limits.
    pub profile: ResourceProfile,
    /// What the agent runs.
    pub plan: Plan,
    /// Whether the account needs a usable shell.
    pub needs_shell: bool,
}

/// Whether a refusal means that the Studio could not decide: its audit event
/// has the outcome `failed` and not `denied` (PRST-04).
#[must_use]
pub fn is_undecided(error: &Error) -> bool {
    error.detail.contains_key("undecided")
}

/// The definitions, and what of them is offered and installed.
pub struct Catalogue {
    config: Arc<Config>,
    directory: PathBuf,
    /// Every built-in type, and every one that the operator defines, also
    /// where its definition was refused.
    definitions: BTreeMap<String, Result<Definition>>,
    folder: Folder,
    /// The files of the operator as they were at the start, which is when a
    /// change of them counts (DL-058).
    found: Found,
    refusals: Mutex<Refusals>,
    scripts: Arc<dyn Scripts>,
    products: Products,
    /// What the operator wrote down about the mirrors.
    artefacts: PathBuf,
}

/// The refused definitions of the operator, of which the audit log hears once
/// for each content (XTND-05).
#[derive(Default)]
struct Refusals {
    told: HashSet<(String, [u8; 32])>,
    waiting: Vec<NewAuditEvent>,
}

impl Catalogue {
    /// The installed definitions, the ones of the operator, and the products
    /// of this host.
    #[must_use]
    pub fn new(config: Arc<Config>) -> Self {
        Self::over(config, DEFINITIONS_DIR.into(), Products::of_this_host())
    }

    /// The definitions of a directory. A type without a file there has the
    /// copy that stands in this program, which is the text of the package.
    #[must_use]
    pub fn over(config: Arc<Config>, directory: PathBuf, products: Products) -> Self {
        let folder = Folder::of_root(&config.definitions_dir);
        // A worker without the program fails, and so does its start.
        let program = std::env::current_exe().unwrap_or_default();
        let scripts = Arc::new(Workers::new(program));
        Self::with_operator(config, directory, products, folder, scripts)
    }

    /// The same with the directory of the operator, and what runs a script.
    #[must_use]
    pub fn with_operator(
        config: Arc<Config>,
        directory: PathBuf,
        products: Products,
        folder: Folder,
        scripts: Arc<dyn Scripts>,
    ) -> Self {
        let mut catalogue = Self {
            config,
            directory,
            definitions: BTreeMap::new(),
            found: folder.read(),
            folder,
            refusals: Mutex::default(),
            scripts,
            products,
            artefacts: ARTEFACTS_FILE.into(),
        };
        for (name, text) in BUILT_IN {
            let read = catalogue.read(name, text);
            if let Err(error) = &read {
                tracing::error!(session_type = name, code = %error.code, "{}", error.message);
            }
            catalogue.definitions.insert(name.to_owned(), read);
        }
        if let Some(error) = &catalogue.found.untrusted {
            tracing::error!(code = %error.code, "{}", error.message);
        }
        for (name, own) in &catalogue.found.types {
            for error in own.definition.as_ref().err().into_iter().flatten() {
                tracing::error!(session_type = %name, code = %error.code, "{}", error.message);
            }
            let definition = own.usable().cloned();
            if let Err(error) = &definition {
                catalogue.refused(name, own.digest, error.code);
            }
            // A type of the Studio is never replaced.
            if !is_defined(name) {
                catalogue.definitions.insert(name.clone(), definition);
            }
        }
        catalogue
    }

    /// The same with another list of what the mirrors have.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_artefacts(mut self, file: PathBuf) -> Self {
        self.artefacts = file;
        self
    }

    /// What the operator wrote down about the mirrors, as it stands now.
    #[must_use]
    pub fn inventory(&self) -> Inventory {
        Inventory::read(&self.artefacts)
    }

    /// The answer of `offline.status` (OPS-06).
    #[must_use]
    pub fn offline(&self, now: Timestamp) -> OfflineStatus {
        let inventory = self.inventory();
        OfflineStatus {
            items: inventory.needed(&self.config),
            problem: inventory.problem(),
            checked_at: now,
        }
    }

    /// What the directory of the operator held at the start.
    #[must_use]
    pub fn found(&self) -> &Found {
        &self.found
    }

    /// Whether a type has this name, good or refused.
    #[must_use]
    pub fn is_known(&self, name: &str) -> bool {
        is_defined(name) || self.definitions.contains_key(name)
    }

    /// Notes that a definition of the operator was refused.
    fn refused(&self, name: &str, digest: [u8; 32], code: ErrorCode) {
        let mut refusals = self.refusals.lock().unwrap_or_else(PoisonError::into_inner);
        if refusals.told.insert((name.to_owned(), digest)) {
            refusals.waiting.push(
                NewAuditEvent::new(AuditKind::DefinitionRefused, Actor::SYSTEM, Outcome::Denied)
                    .about(name)
                    .because(code)
                    .with("definition", name),
            );
        }
    }

    /// The events of the refusals that nobody has written yet.
    #[must_use]
    pub fn take_refusals(&self) -> Vec<NewAuditEvent> {
        let mut refusals = self.refusals.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut refusals.waiting)
    }

    fn read(&self, name: &str, built_in: &str) -> Result<Definition> {
        let file = self.directory.join(format!("{name}.toml"));
        let invalid = |what: &str| {
            Error::new(
                ErrorCode::SessionTypeDefinitionInvalid,
                format!("The definition file of the session type {name} {what}."),
            )
        };
        let definition = match std::fs::read_to_string(file) {
            Ok(text) => Definition::parse(name, &text)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Definition::parse(name, built_in)?
            }
            Err(_) => return Err(invalid("cannot be read")),
        };
        if definition.name == name {
            Ok(definition)
        } else {
            Err(invalid("has the name of another type"))
        }
    }

    /// Every type with its definition, or why that was refused.
    pub fn definitions(&self) -> impl Iterator<Item = (&str, Result<&Definition, &Error>)> {
        self.definitions
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_ref()))
    }

    /// Whether the products of a definition are installed on this host.
    pub async fn installed(&self, definition: &Definition) -> Installed {
        self.products.ask(definition).await
    }

    /// The same with the whole time that a slow product may take.
    pub async fn installed_patiently(&self, definition: &Definition) -> Installed {
        self.products.ask_patiently(definition).await
    }

    /// Finds out in advance what the first start would have to wait for.
    pub async fn warm(&self) {
        for name in &self.config.session_types {
            if self.is_of_host(name)
                && let Some(Ok(definition)) = self.definitions.get(name.as_str())
                && let Err(why) = self
                    .installed_patiently(definition)
                    .await
                    .verdict(definition)
            {
                tracing::warn!(session_type = %name, "{why}");
            }
        }
    }

    /// Says that every product is installed at its checked version, and looks
    /// at nothing of this host.
    #[cfg(any(test, feature = "test-support"))]
    pub fn assume_installed(&self) {
        self.products.assume_installed();
    }

    /// The backend of a start: the one it names, else the default of the
    /// person. A name that nothing has and a backend that the person may not
    /// use have one answer (BKND-01).
    ///
    /// A start asks this before it resolves the account, and [`Self::resolve`]
    /// after it.
    pub fn backend(&self, who: Person<'_>, name: Option<&str>) -> Result<&Backend> {
        let mut usable = self.config.backends.iter().filter(|b| may_use(b, who));
        match name {
            Some(name) => usable.find(|b| b.name == name),
            None => {
                let mut usable = usable.peekable();
                let first = usable.peek().copied();
                usable.find(|b| b.default).or(first)
            }
        }
        .ok_or_else(|| Error::of(ErrorCode::LauncherBackendNotAllowed))
    }

    /// The names of a start for its audit event, whether it is refused or not.
    #[must_use]
    pub fn named(&self, request: &StartSession) -> Named {
        let Environment::Preset { name } = &request.environment;
        let (asked_type, asked_profile) = asked(request);
        let or_asked =
            |found: Result<&str>, asked: Option<&str>| found.ok().or(asked).map(str::to_owned);
        let (session_type, resource_profile) = match self.preset(name) {
            Some(preset) => (
                or_asked(preset.session_type(asked_type), asked_type),
                or_asked(preset.resource_profile(asked_profile), asked_profile),
            ),
            None => (
                asked_type.map(str::to_owned),
                asked_profile.map(str::to_owned),
            ),
        };
        Named {
            session_type,
            preset: name.clone(),
            resource_profile,
        }
    }

    /// Resolves the defaults of a start and checks it: the steps 3 to 5 of
    /// SOPS-01, of which step 4 has the order of PRST-04. The names in the
    /// answer are the ones that are stored, and are never resolved again.
    pub async fn resolve(&self, caller: &Caller, request: &StartSession) -> Result<SessionSpec> {
        let spec = self.choose(caller.into(), caller.user, request)?;
        self.can_start(&spec).await?;
        Ok(SessionSpec {
            home: match &request.home {
                Some(home) => HomeSpec::from_value(home)?,
                None => HomeSpec::User,
            },
            ..spec
        })
    }

    /// The names of a start, with the defaults of its preset, for a person
    /// who may choose them. Nothing is asked of a host.
    pub fn choose(
        &self,
        who: Person<'_>,
        owner: UserId,
        request: &StartSession,
    ) -> Result<SessionSpec> {
        let backend = self.backend(who, request.backend.as_deref())?;
        let Environment::Preset { name } = &request.environment;
        let (mut session_type, mut profile) = asked(request);
        if let Some(preset) = self.preset(name) {
            session_type = Some(preset.session_type(session_type)?);
            profile = Some(preset.resource_profile(profile)?);
        }
        let (session_type, profile) = self.judge(who, session_type, name, profile)?;
        Ok(SessionSpec {
            owner,
            session_type: session_type.to_owned(),
            environment: request.environment.clone(),
            resource_profile: profile.to_owned(),
            backend: backend.name.clone(),
            identity_source: source_of(backend),
            home: HomeSpec::User,
        })
    }

    /// Checks a stored session again before a resume, against what is offered
    /// now (PRST-05). The same steps, and no default is resolved.
    pub async fn recheck(&self, who: Person<'_>, spec: &SessionSpec) -> Result<()> {
        self.backend(who, Some(&spec.backend))?;
        let Environment::Preset { name } = &spec.environment;
        let (session_type, profile) = (Some(&*spec.session_type), Some(&*spec.resource_profile));
        self.judge(who, session_type, name, profile)?;
        self.can_start(spec).await
    }

    /// Whether what was chosen can start at all: the end of PRST-04.
    async fn can_start(&self, spec: &SessionSpec) -> Result<()> {
        let Environment::Preset { name } = &spec.environment;
        let named = |b: &&Backend| b.name == spec.backend;
        let backend = self.config.backends.iter().find(named);
        let (Some(preset), Some(backend)) = (self.preset(name), backend) else {
            return Err(Error::of(ErrorCode::InternalUnexpected));
        };
        self.available(&spec.session_type, preset, backend).await
    }

    /// The fixed order of PRST-04, but for what the host has. The first
    /// refusal is the answer. A name is absent only where the preset does not
    /// exist.
    fn judge<'n>(
        &self,
        who: Person<'_>,
        session_type: Option<&'n str>,
        preset_name: &str,
        profile: Option<&'n str>,
    ) -> Result<(&'n str, &'n str)> {
        let refuse = |code, what: String| Error::new(code, what).with("preset", preset_name);
        if let Some(name) = session_type {
            if !self.is_known(name) {
                return Err(Error::new(
                    ErrorCode::SessionTypeUnknown,
                    format!("There is no session type {name}."),
                )
                .with("session_type", name));
            }
            if !self.is_enabled(name) {
                return Err(Error::new(
                    ErrorCode::SessionTypeDisabled,
                    format!("The session type {name} is not enabled."),
                )
                .with("session_type", name));
            }
        }
        let (Some(preset), Some(session_type), Some(profile)) =
            (self.preset(preset_name), session_type, profile)
        else {
            return Err(refuse(
                ErrorCode::PresetUnknown,
                format!("There is no preset {preset_name}."),
            ));
        };
        if !admits(preset, who) {
            return Err(refuse(
                ErrorCode::PresetNotOffered,
                format!("The preset {preset_name} is not offered to you."),
            ));
        }
        if !preset.session_types.iter().any(|t| t == session_type) {
            return Err(refuse(
                ErrorCode::PresetTypeNotOffered,
                format!("The preset {preset_name} does not offer the session type {session_type}."),
            )
            .with("session_type", session_type));
        }
        if self.profile(profile).is_none() {
            return Err(refuse(
                ErrorCode::ProfileUnknown,
                format!("There is no resource profile {profile}."),
            )
            .with("resource_profile", profile));
        }
        if !preset.resource_profiles.iter().any(|p| p == profile) {
            return Err(refuse(
                ErrorCode::PresetProfileNotOffered,
                format!("The preset {preset_name} does not offer the resource profile {profile}."),
            )
            .with("resource_profile", profile));
        }
        Ok((session_type, profile))
    }

    /// The orders 8 and 9.
    async fn available(&self, name: &str, preset: &Preset, backend: &Backend) -> Result<()> {
        let unavailable = |why: String| {
            Error::new(
                ErrorCode::SessionTypeUnavailable,
                format!(
                    "The session type {name} cannot start from the preset {}: {why}.",
                    preset.name
                ),
            )
            .with("session_type", name)
            .with("preset", preset.name.as_str())
        };
        let definition = self.definition(name).map_err(|error| match error.code {
            // Why, by its code; the rest is for the operator (DL-247).
            code if self.found.types.contains_key(name) => {
                unavailable("its definition was refused".into()).with("refusal", code.as_str())
            }
            ErrorCode::SessionTypeDefinitionInvalid => {
                unavailable("its definition is not valid".into())
            }
            _ => error,
        })?;
        let own = self.found.types.get(name).filter(|_| !is_defined(name));
        if own.is_some_and(|own| own.script.is_some()) && !self.config.scripts_enabled {
            return Err(unavailable("scripts are disabled".into()));
        }
        if !serves(backend, preset) {
            return Err(unavailable(format!(
                "the backend {} cannot serve its base",
                backend.name
            )));
        }
        let inventory = self.inventory();
        inventory.admit(backend.kind, &preset.base)?;
        if let Some(cluster) = &backend.kubernetes {
            inventory.admit(backend.kind, cluster.agent_image.as_str())?;
        }
        // What an image or another host holds is not known before the person
        // has it. The start brings it, and fails where the product is missing.
        if backend.kind == BackendKind::Systemd {
            let installed = self.products.ask(definition).await;
            installed.verdict(definition).map_err(|why| {
                let mut error = unavailable(format!("{why} (base {})", preset.base))
                    .with("product", installed.product(definition))
                    .with("base", preset.base.as_str());
                if let Installed::OutOfRange { range, found, .. } = &installed {
                    error = error
                        .with("range", range.as_str())
                        .with("found", found.as_str());
                }
                if matches!(installed, Installed::Unanswered) {
                    error = error.with("undecided", true);
                }
                error
            })?;
        }
        // The file may have been changed since it was read. The new text is
        // for the next restart, but one that is refused starts nothing.
        if own.is_some() {
            return self.still_good(name).map_err(|code| {
                unavailable("its definition is no longer valid".into())
                    .with("refusal", code.as_str())
            });
        }
        let built_in = BUILT_IN.iter().find(|(n, _)| *n == name);
        match built_in.map(|(_, text)| self.read(name, text)) {
            Some(Err(e)) if e.code == ErrorCode::SessionTypeDefinitionInvalid => {
                Err(unavailable("its definition is no longer valid".into()))
            }
            Some(Err(error)) => Err(error),
            _ => Ok(()),
        }
    }

    /// Reads the files of the operator again. What is new in them is for the
    /// next start of the server.
    fn still_good(&self, name: &str) -> Result<(), ErrorCode> {
        let now = self.folder.read();
        let gone = ErrorCode::SessionTypeDefinitionInvalid;
        let own: &Own = now.types.get(name).ok_or(gone)?;
        own.usable().map(drop).map_err(|error| {
            self.refused(name, own.digest, error.code);
            error.code
        })
    }

    /// Runs the script of the type of a resolved start, where it has one, and
    /// checks what it returned (XTND-03). It is run once for each start; the
    /// answer goes with the session.
    pub async fn script(&self, who: Person<'_>, spec: &SessionSpec) -> Result<Option<Returned>> {
        let name = &spec.session_type;
        let own = self.found.types.get(name).filter(|_| !is_defined(name));
        let Some((own, script)) = own.and_then(|own| Some((own, own.script.as_ref()?))) else {
            return Ok(None);
        };
        let Environment::Preset { name: preset } = &spec.environment;
        let backend = self.config.backends.iter().find(|b| b.name == spec.backend);
        let backend = backend.ok_or_else(|| Error::of(ErrorCode::LauncherBackendNotAllowed))?;
        let sorted = |mut list: Vec<String>| {
            list.sort_unstable();
            list
        };
        let ctx = Context {
            user: who.name.to_owned(),
            groups: sorted(who.groups.to_vec()),
            roles: who.roles(),
            preset: preset.clone(),
            backend_kind: backend.kind.as_str().to_owned(),
            profile: spec.resource_profile.clone(),
        };
        let returned = match script {
            Script::Text(source) => self.scripts.plan(name, source, ctx).await,
            Script::TooLong => Err(script::limit(name, "source")),
        };
        let checked = returned.and_then(|returned| {
            self.definition(name)?.scripted(&returned)?;
            Ok(returned)
        });
        match checked {
            Ok(returned) => Ok(Some(returned)),
            Err(error) => {
                if !is_undecided(&error) && error.code != ErrorCode::InternalUnexpected {
                    self.refused(name, own.digest, error.code);
                }
                Err(error)
            }
        }
    }

    /// The facts of a launch as it was resolved, for the policy (POLC-01).
    /// `None` where one of them cannot be told any more.
    #[must_use]
    pub fn facts(&self, who: Person<'_>, spec: &SessionSpec) -> Option<Facts> {
        let Environment::Preset { name: preset } = &spec.environment;
        let backend = self
            .config
            .backends
            .iter()
            .find(|b| b.name == spec.backend)?;
        Some(
            Facts::default()
                .with(Fact::User, who.name)
                .with_all(Fact::Groups, who.groups.to_vec())
                .with_all(Fact::Roles, who.roles())
                .with(Fact::SessionType, spec.session_type.as_str())
                .with(Fact::EnvironmentKind, "preset")
                .with(Fact::Preset, preset.as_str())
                .with(Fact::Backend, backend.name.as_str())
                .with(Fact::BackendKind, backend.kind.as_str())
                .with_profile(self.profile(&spec.resource_profile)?),
        )
    }

    /// Where a product keeps what must not lie on a file server: in a pod the
    /// directory of its template, and else the one of the home.
    fn local_state(&self, backend: &str, identity: &PosixIdentity) -> PathBuf {
        match self.cluster(backend) {
            Some(b) => pod::local_state(b.identity_mode).into(),
            None => host_local_state(&identity.home),
        }
    }

    /// The entry of a backend, where it is a cluster.
    fn cluster(&self, backend: &str) -> Option<&Backend> {
        let mut backends = self.config.backends.iter();
        backends.find(|b| b.name == backend && b.kind == BackendKind::Kubernetes)
    }

    /// The definition of a type with what its script returned for a session.
    fn definition_of(
        &self,
        name: &str,
        returned: Option<&Returned>,
    ) -> Result<Cow<'_, Definition>> {
        let definition = self.definition(name)?;
        Ok(match returned {
            Some(returned) => Cow::Owned(definition.scripted(returned)?),
            None => Cow::Borrowed(definition),
        })
    }

    /// The definition of a type, or why it has none.
    fn definition(&self, name: &str) -> Result<&Definition> {
        match self.definitions.get(name) {
            Some(Ok(definition)) => Ok(definition),
            Some(Err(error)) => Err(error.clone()),
            None if CONTRACT_ONLY.contains(&name) => Err(Error::new(
                ErrorCode::SessionTypeUnavailable,
                format!("The session type {name} has not shipped yet."),
            )
            .with("session_type", name)),
            None => Err(Error::of(ErrorCode::SessionTypeUnknown)),
        }
    }

    /// The plan of a session type for one object of a backend. It needs no
    /// preset, so a running session keeps it when its preset is withdrawn.
    pub fn plan(
        &self,
        session_type: &str,
        backend: &str,
        object: &ObjectName,
        identity: &PosixIdentity,
        session_host: &str,
        returned: Option<&Returned>,
    ) -> Result<Plan> {
        let definition = self.definition_of(session_type, returned)?;
        let gallery = gallery_value(self.config.extensions.gallery_url.as_deref());
        definition.resolve(&Resolution {
            runtime_dir: &names::session_runtime_dir(object),
            home: &identity.home,
            // The workspace of an environment of the kind preset is the home.
            workspace: &identity.home,
            shell: match self.cluster(backend) {
                Some(_) => Path::new(pod::ACCOUNT_SHELL),
                None => &identity.shell,
            },
            local_state: &self.local_state(backend, identity),
            session_host,
            gallery: Some(&gallery),
            ai_chat: self.config.code_server_ai_chat,
            port: match definition.listener.form {
                ListenerForm::UnixSocket => None,
                ListenerForm::LoopbackTcp => Some(free_port()?),
            },
        })
    }

    /// What a launch of a session takes from here, as it stands now.
    pub fn launch(
        &self,
        spec: &SessionSpec,
        object: &ObjectName,
        identity: &PosixIdentity,
        session_host: &str,
        returned: Option<&Returned>,
    ) -> Result<Launch> {
        let Environment::Preset { name } = &spec.environment;
        let definition = self.definition(&spec.session_type)?;
        let backend = self.config.backends.iter().find(|b| b.name == spec.backend);
        // Nothing but the bridge asks who comes, so everybody whose process
        // shares its loopback would be let in (DL-242).
        if definition.needs_own_network() && backend.is_none_or(|b| shares_loopback(b.kind)) {
            let what = Protection::PrivateListener.as_str();
            return Err(protection_missing(&spec.backend, what));
        }
        Ok(Launch {
            base: self
                .preset(name)
                .ok_or_else(|| Error::of(ErrorCode::PresetUnknown))?
                .base
                .clone(),
            profile: self
                .profile(&spec.resource_profile)
                .ok_or_else(|| Error::of(ErrorCode::ProfileUnknown))?
                .clone(),
            plan: self.plan(
                &spec.session_type,
                &spec.backend,
                object,
                identity,
                session_host,
                returned,
            )?,
            needs_shell: definition.needs_shell,
        })
    }

    /// What is offered to a person now. It is a list to pick from and no
    /// permission: a start is judged again.
    #[must_use]
    pub fn offer(&self, who: Person<'_>) -> Offer {
        let offered =
            |name: &str| self.is_enabled(name) && matches!(self.definitions.get(name), Some(Ok(_)));
        let admitted: Vec<&Preset> = self
            .config
            .presets
            .iter()
            .filter(|p| admits(p, who))
            .collect();
        let presets = admitted
            .iter()
            .map(|p| PresetView {
                name: p.name.clone(),
                title: p.title.clone(),
                session_types: p
                    .session_types
                    .iter()
                    .filter(|t| offered(t))
                    .cloned()
                    .collect(),
                resource_profiles: p.resource_profiles.clone(),
                default_session_type: p
                    .session_type(None)
                    .ok()
                    .filter(|t| offered(t))
                    .map(Into::into),
                default_resource_profile: p.resource_profile(None).ok().map(Into::into),
            })
            .collect();
        let session_types = self
            .config
            .session_types
            .iter()
            .filter(|t| admitted.iter().any(|p| p.session_types.contains(t)))
            .filter_map(|t| self.definitions.get(t.as_str())?.as_ref().ok())
            .map(|d| SessionTypeView {
                name: d.name.clone(),
                title: d.title.clone(),
                product: d.product.clone(),
                licence: d.licence().to_owned(),
                unavailable: self.why_not(d, |d| {
                    // An image or a program of the operator can have what the
                    // host has not.
                    admitted.iter().any(|p| {
                        p.session_types.contains(&d.name)
                            && self.config.backends.iter().any(|b| {
                                b.kind != BackendKind::Systemd && may_use(b, who) && serves(b, p)
                            })
                    })
                }),
                partial_protections: self
                    .config
                    .backends
                    .iter()
                    .filter(|b| may_use(b, who))
                    .any(|b| d.partial_listener(shares_loopback(b.kind)).is_some())
                    .then_some(Protection::PrivateListener)
                    .into_iter()
                    .collect(),
            })
            .collect();
        let profiles = self
            .config
            .profiles
            .iter()
            .filter(|r| {
                admitted
                    .iter()
                    .any(|p| p.resource_profiles.contains(&r.name))
            })
            .map(|r| ProfileView {
                name: r.name.clone(),
                cpu: r.cpu,
                memory: r.memory,
                processes: r.processes,
            })
            .collect();
        let default = self.backend(who, None).ok().map(|b| b.name.as_str());
        let mut backends: Vec<_> = self
            .config
            .backends
            .iter()
            .filter(|b| may_use(b, who))
            .map(|b| BackendView {
                name: b.name.clone(),
                kind: b.kind,
                default: Some(b.name.as_str()) == default,
            })
            .collect();
        backends.sort_by_key(|b| !b.default);
        Offer {
            presets,
            session_types,
            profiles,
            backends,
        }
    }

    /// The limits of a session: of its preset, else of its type, else of
    /// `[idle]`, each by itself.
    #[must_use]
    pub fn limits(&self, spec: &SessionSpec, returned: Option<&Returned>) -> Limits {
        let Environment::Preset { name } = &spec.environment;
        let preset = self.preset(name);
        let own = self.definition_of(&spec.session_type, returned).ok();
        let own = own.as_ref().map(|d| &d.idle);
        let all = &self.config.idle;
        let idle = preset
            .and_then(|p| p.idle_timeout)
            .or_else(|| own?.idle_timeout)
            .or(all.idle_timeout);
        let lifetime = preset
            .and_then(|p| p.max_lifetime)
            .or_else(|| own?.max_lifetime)
            .or(all.max_lifetime);
        Limits {
            idle: idle.map(|d| d.std()),
            lifetime: lifetime.map(|d| d.std()),
        }
    }

    /// The limits that the definition of a type states.
    #[must_use]
    pub fn idle(&self, session_type: &str) -> Option<&Idle> {
        self.definition(session_type).ok().map(|d| &d.idle)
    }

    /// The signals that the definition of a type names, or its script for a
    /// session.
    #[must_use]
    pub fn signals(&self, session_type: &str, returned: Option<&Returned>) -> Vec<Signal> {
        self.definition_of(session_type, returned)
            .map_or_else(|_| Vec::new(), |d| d.activity.signals.clone())
    }

    /// Why a type cannot be started now, as far as that is known.
    /// `elsewhere` tells whether the person can have the type from an image or
    /// from a program of the operator.
    fn why_not(
        &self,
        definition: &Definition,
        elsewhere: impl Fn(&Definition) -> bool,
    ) -> Option<String> {
        let own = self.found.types.get(&definition.name);
        if own.is_some_and(|own| own.script.is_some()) && !self.config.scripts_enabled {
            return Some("scripts are disabled".to_owned());
        }
        let installed = self
            .products
            .last(definition)
            .filter(|_| !elsewhere(definition))?;
        installed.verdict(definition).err()
    }

    /// Whether the operator enabled the type.
    #[must_use]
    pub fn is_enabled(&self, name: &str) -> bool {
        self.config.session_types.iter().any(|t| t == name)
    }

    /// Whether sessions of the type have the product of the host: with a
    /// process backend, unless every preset with the type names an image.
    #[must_use]
    pub fn is_of_host(&self, session_type: &str) -> bool {
        let mut offers = self.offers(session_type).peekable();
        self.config
            .backends
            .iter()
            .any(|b| b.kind == BackendKind::Systemd)
            && (offers.peek().is_none() || offers.any(|p| names::is_entry_name(&p.base)))
    }

    /// Whether some preset with the type has a base for the backend.
    #[must_use]
    pub fn is_served(&self, session_type: &str, backend: &str) -> bool {
        let backend = self.config.backends.iter().find(|b| b.name == backend);
        backend.is_some_and(|b| self.offers(session_type).any(|p| serves(b, p)))
    }

    fn offers<'c>(&'c self, session_type: &'c str) -> impl Iterator<Item = &'c Preset> {
        let presets = self.config.presets.iter();
        presets.filter(move |p| p.session_types.iter().any(|t| t == session_type))
    }

    fn preset(&self, name: &str) -> Option<&Preset> {
        self.config.presets.iter().find(|p| p.name == name)
    }

    fn profile(&self, name: &str) -> Option<&ResourceProfile> {
        self.config.profiles.iter().find(|p| p.name == name)
    }
}

/// Whether a backend can start from the base of a preset: a process backend
/// has the software of its host, under a name, and one with containers an
/// image. What a base is to a program of the operator only that program knows.
#[must_use]
pub fn serves(backend: &Backend, preset: &Preset) -> bool {
    match backend.kind {
        BackendKind::Systemd => names::is_entry_name(&preset.base),
        BackendKind::Container | BackendKind::Kubernetes => ImageRef::parse(&preset.base).is_some(),
        BackendKind::External => true,
    }
}

/// Whether the sessions of a backend have the loopback of their host.
#[must_use]
pub const fn shares_loopback(kind: BackendKind) -> bool {
    !matches!(kind, BackendKind::Container | BackendKind::Kubernetes)
}

/// A port of loopback that nothing uses now, as the kernel picks it. The agent
/// starts nothing where somebody else was faster.
fn free_port() -> Result<u16> {
    let free = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0));
    let port = free.and_then(|l| l.local_addr()).map(|a| a.port());
    port.map_err(|e| {
        Error::new(
            ErrorCode::LauncherStartFailed,
            format!("No port of loopback is free for the product: {e}."),
        )
    })
}

fn asked(request: &StartSession) -> (Option<&str>, Option<&str>) {
    (
        request.session_type.as_deref(),
        request.resource_profile.as_deref(),
    )
}

fn admits(preset: &Preset, who: Person<'_>) -> bool {
    preset.admits(who.name, who.groups, who.administrator)
}

/// The three lists of a backend are one union, and none means everybody.
fn may_use(backend: &Backend, who: Person<'_>) -> bool {
    let (users, groups, roles) = (
        &backend.allow_users,
        &backend.allow_groups,
        &backend.allow_roles,
    );
    (users.is_empty() && groups.is_empty() && roles.is_empty())
        || users.iter().any(|u| u == who.name)
        || groups.iter().any(|g| who.groups.contains(g))
        || roles
            .iter()
            .any(|r| r == "user" || (r == "administrator" && who.administrator))
}

#[cfg(test)]
mod operator_tests;
#[cfg(test)]
mod tests;
