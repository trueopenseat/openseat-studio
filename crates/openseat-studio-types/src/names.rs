//! Names that more than one program must agree on.

/// The name of the program and of its service account.
pub const PRODUCT: &str = "openseat-studio";
/// The default port of the server.
pub const DEFAULT_PORT: u16 = 8490;
/// The default port of the health listener.
pub const DEFAULT_HEALTH_PORT: u16 = 9180;
/// The configuration file, unless `--config` or [`CONFIG_ENV`] names another.
pub const CONFIG_FILE: &str = "/etc/openseat-studio/studio.toml";
/// The variable that names the configuration file.
pub const CONFIG_ENV: &str = "OPENSEAT_STUDIO_CONFIG";
/// The variable by which the client finds the server.
pub const SERVER_ENV: &str = "OPENSEAT_STUDIO_SERVER";
/// The variable that names the profile for the client.
pub const PROFILE_ENV: &str = "OPENSEAT_STUDIO_PROFILE";
/// The variable that holds an API token for the client.
pub const TOKEN_ENV: &str = "OPENSEAT_STUDIO_TOKEN";
/// The variable that names the directory of the client's files.
pub const CONFIG_DIR_ENV: &str = "OPENSEAT_STUDIO_CONFIG_DIR";
/// What the operator wrote down about the content of the mirrors (OPS-06).
pub const ARTEFACTS_FILE: &str = "/etc/openseat-studio/artefacts.toml";
/// The policy file of the root helper.
pub const HELPER_CONFIG_FILE: &str = "/etc/openseat-studio/helper.toml";
/// The configuration file of the PAM broker.
pub const PAMD_CONFIG_FILE: &str = "/etc/openseat-studio/pamd.toml";
/// The socket of the root helper.
pub const HELPER_SOCKET: &str = "/run/openseat-studio-helper/helper.sock";
/// The socket of the PAM broker.
pub const PAMD_SOCKET: &str = "/run/openseat-studio-pamd/pamd.sock";
/// The directory of everything that does not outlive the host.
pub const RUNTIME_ROOT: &str = "/run/openseat-studio";
/// The directory that holds one directory per session object.
pub const SESSION_RUNTIME_ROOT: &str = "/run/openseat-studio/s";
/// The bootstrap file inside the runtime directory of a session.
pub const BOOTSTRAP_FILE: &str = "bootstrap.json";
/// The variable that names the bootstrap file to the agent. Its value is a
/// path and never a secret, and the product does not get it.
pub const BOOTSTRAP_ENV: &str = "OPENSEAT_STUDIO_AGENT_BOOTSTRAP";
/// The variable that names the runtime directory of the generation.
pub const RUNTIME_DIR_ENV: &str = "OPENSEAT_STUDIO_RUNTIME_DIR";
/// The variable that names the home of the person, in every session.
pub const HOME_ENV: &str = "OPENSEAT_STUDIO_HOME";
/// How much sooner the kernel ends a program of the person than the agent,
/// when the memory of the session is used up. The unit is a thousandth of the
/// memory that the session may use.
pub const PRODUCT_OOM_SCORE: i32 = 500;
/// What a canary saw, inside its runtime directory.
pub const CANARY_FILE: &str = "canary.json";
/// The file with the secret between the agent and the product.
pub const BRIDGE_SECRET_FILE: &str = "bridge.secret";
/// The socket of the product inside the runtime directory.
pub const PRODUCT_SOCKET: &str = "product.sock";
/// The directory with one scratch directory per canary.
pub const CANARY_ROOT: &str = "/run/openseat-studio/canary";
/// The directory with the evidence of the canary, one file per backend.
pub const EVIDENCE_DIR: &str = "/var/lib/openseat-studio-helper/check-evidence";
/// The directory in which the helper keeps whose container an object is, one
/// file per object. Root alone reads and writes it.
pub const CONTAINER_OWNERS_DIR: &str = "/var/lib/openseat-studio-helper/containers";
/// The program that runs inside a session.
pub const AGENT_PROGRAM: &str = "/usr/lib/openseat-studio/openseat-studio-agent";
/// The slice of every session unit.
pub const SESSION_SLICE: &str = "openseat-studio.slice";
/// The PAM service of a session unit.
pub const SESSION_PAM_SERVICE: &str = "openseat-studio-session";
/// The path at which an agent connects.
pub const AGENT_PATH: &str = "/api/v1/agent/connect";
/// The WebSocket subprotocol of the agent channel.
pub const AGENT_SUBPROTOCOL: &str = "openseat-studio-agent.v1";
/// The header with the id of a request.
pub const REQUEST_ID_HEADER: &str = "X-OpenSeat-Studio-Request-Id";
/// The header with the code of an error that the Studio itself answers.
pub const ERROR_HEADER: &str = "X-OpenSeat-Studio-Error";
/// On a request that nobody made, such as a page that reads itself again: it is
/// judged as any other and does not count as a use of the sign-in. Whatever
/// its value is, a sender can only shorten its own sign-in with it.
pub const UNATTENDED_HEADER: &str = "X-OpenSeat-Studio-Unattended";
/// The header with the secret that an authenticating proxy shares (SIGN-06).
pub const PROXY_SECRET_HEADER: &str = "X-OpenSeat-Studio-Proxy-Secret";
/// The cookie of a sign-in session.
pub const SESSION_COOKIE: &str = "__Host-openseat_studio_session";
/// The cookie of a content host.
pub const CONTENT_COOKIE: &str = "__Host-openseat_studio_content";
/// The cookie of a visitor of a public link, on its port host.
pub const LINK_COOKIE: &str = "__Host-openseat_studio_port_link";
/// The path of the public links on a port host. The credential follows it.
pub const LINK_PATH: &str = "/.openseat-studio/link/";
/// The cookie of a sign-in flow in progress.
pub const FLOW_COOKIE: &str = "__Host-openseat_studio_flow";
/// The routing cookie.
pub const ROUTE_COOKIE: &str = "__Host-openseat_studio_route";
/// The cookie of a handoff in progress.
pub const STATE_COOKIE: &str = "__Host-openseat_studio_state";

/// Whether the text can be the name of a variable of the environment.
#[must_use]
pub fn is_variable(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Whether the variable belongs to the Studio, so that nobody else sets it.
#[must_use]
pub fn is_own_variable(name: &str) -> bool {
    name.starts_with("OPENSEAT_STUDIO_")
}

/// The label that marks an object of the Studio.
pub const LABEL_MANAGED_BY: &str = "studio.openseat.eu/managed-by";
/// The label with the id of the installation.
pub const LABEL_INSTALLATION: &str = "studio.openseat.eu/installation-id";
/// The label with the id of the session.
pub const LABEL_SESSION: &str = "studio.openseat.eu/session-id";
/// The label with the generation.
pub const LABEL_GENERATION: &str = "studio.openseat.eu/generation";

/// The label with the start mark of the generation.
pub const LABEL_START_MARK: &str = "studio.openseat.eu/start-mark";
/// The label with the name of the backend. Two entries of the configuration
/// can use the same storage, and each lists its own objects alone.
pub const LABEL_BACKEND: &str = "studio.openseat.eu/backend";

/// The directory of the agent socket, which holds nothing else.
pub const AGENT_SOCKET_DIR: &str = "/run/openseat-studio/agent";
/// The directory with one directory of container storage per account.
pub const CONTAINER_STORAGE_ROOT: &str = "/var/lib/openseat-studio-storage";
/// The home of every Podman command of the Studio. Root alone writes it.
pub const PODMAN_HOME: &str = "/usr/lib/openseat-studio/podman";
/// The directory in the storage of an account that Podman uses for the rest.
pub const PODMAN_DATA_DIR: &str = "openseat-studio-podman";
/// The directory in the runtime directory of a container session that is its
/// `XDG_RUNTIME_DIR`.
pub const XDG_DIR: &str = "xdg";
/// The options with which every Podman command of the Studio works: where a
/// person's images and containers are, and that Podman makes control groups
/// itself.
#[must_use]
pub fn podman_options(root: &std::path::Path, run_root: &std::path::Path) -> [String; 4] {
    [
        "--cgroup-manager=cgroupfs".into(),
        "--storage-driver=overlay".into(),
        format!("--root={}", root.display()),
        format!("--runroot={}", run_root.display()),
    ]
}

/// The local name that an image gets when a session can start from it. The
/// tag is the key of the job that made it ready.
pub const READY_IMAGE: &str = "localhost/openseat-studio-ready";

/// The container of a session object.
#[must_use]
pub fn session_container(object: &crate::handle::ObjectName) -> String {
    format!("openseat-studio-{object}")
}

/// The unit that runs the client of Podman for a session object:
/// `openseat-studio-c-<handle>-g<generation>.service`.
#[must_use]
pub fn container_unit(object: &crate::handle::ObjectName) -> String {
    format!(
        "openseat-studio-c-{}-g{}.service",
        object.handle(),
        object.generation()
    )
}

/// The object name of a unit with a client of Podman, else `None`.
#[must_use]
pub fn object_of_container_unit(unit: &str) -> Option<crate::handle::ObjectName> {
    let name = unit
        .strip_prefix("openseat-studio-c-")?
        .strip_suffix(".service")?;
    crate::handle::ObjectName::parse(&format!("s-{name}")).ok()
}

/// The object name of a container, else `None`.
#[must_use]
pub fn object_of_container(name: &str) -> Option<crate::handle::ObjectName> {
    crate::handle::ObjectName::parse(name.strip_prefix("openseat-studio-")?).ok()
}

/// The systemd unit of a session object. No wider pattern than
/// `openseat-studio-s-*` may be used to list them: the Hub has units too.
#[must_use]
pub fn session_unit(object: &crate::handle::ObjectName) -> String {
    format!("openseat-studio-{object}.service")
}

/// The object name of a unit, and `None` for a unit that is no session's.
#[must_use]
pub fn object_of_unit(unit: &str) -> Option<crate::handle::ObjectName> {
    let name = unit
        .strip_prefix("openseat-studio-")?
        .strip_suffix(".service")?;
    crate::handle::ObjectName::parse(name).ok()
}

/// The runtime directory of a session object:
/// `/run/openseat-studio/s/<handle>-g<generation>`.
#[must_use]
pub fn session_runtime_dir(object: &crate::handle::ObjectName) -> std::path::PathBuf {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(root) = TEST_RUNTIME_ROOT.get() {
        return root.join(object.as_str());
    }
    std::path::Path::new(SESSION_RUNTIME_ROOT).join(format!(
        "{}-g{}",
        object.handle(),
        object.generation()
    ))
}

/// Another parent of the runtime directories for the whole process of a test
/// that has no right on `/run`.
#[cfg(any(test, feature = "test-support"))]
pub static TEST_RUNTIME_ROOT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// The `XDG_RUNTIME_DIR` of the sessions of one account, which the helper
/// makes with the first and removes with the last of them.
#[must_use]
pub fn user_runtime_dir(uid: u32) -> std::path::PathBuf {
    format!("/run/openseat-studio/user-{uid}").into()
}

/// The file with what the canary showed about a backend.
#[must_use]
pub fn evidence_file(backend: &str) -> std::path::PathBuf {
    std::path::Path::new(EVIDENCE_DIR).join(format!("{backend}.json"))
}

/// Whether the text can name a backend, a preset or a resource profile:
/// 1 to 63 letters, digits and hyphens.
#[must_use]
pub fn is_entry_name(text: &str) -> bool {
    (1..=63).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Whether the text is a portable POSIX account name, at most 32 characters.
#[must_use]
pub fn is_account_name(text: &str) -> bool {
    let b = text.as_bytes();
    (1..=32).contains(&b.len())
        && matches!(b[0], b'a'..=b'z' | b'_')
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Whether the text is a lower-case DNS name with at least one dot and no
/// address of a machine.
#[must_use]
pub fn is_host_name(text: &str) -> bool {
    text.len() <= 253
        && text.contains('.')
        && text.parse::<std::net::IpAddr>().is_err()
        && text.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle::Handle;

    #[test]
    fn units_and_directories_follow_the_object_name() {
        let object = Handle::parse("abcdefghijklmnop").unwrap().object_name(3);
        let unit = session_unit(&object);
        assert_eq!(unit, "openseat-studio-s-abcdefghijklmnop-g3.service");
        assert_eq!(object_of_unit(&unit), Some(object.clone()));
        assert_eq!(object_of_unit("openseat-studio-helper.service"), None);
        assert_eq!(
            object_of_unit("openseat-s-abcdefghijklmnop-g3.service"),
            None
        );
        let unit = container_unit(&object);
        assert_eq!(unit, "openseat-studio-c-abcdefghijklmnop-g3.service");
        assert_eq!(object_of_container_unit(&unit), Some(object.clone()));
        assert_eq!(object_of_unit(&unit), None);
        assert_eq!(object_of_container_unit(&session_unit(&object)), None);
        let container = session_container(&object);
        assert_eq!(container, "openseat-studio-s-abcdefghijklmnop-g3");
        assert_eq!(object_of_container(&container), Some(object.clone()));
        assert_eq!(
            session_runtime_dir(&object).to_str(),
            Some("/run/openseat-studio/s/abcdefghijklmnop-g3")
        );
    }

    #[test]
    fn names_are_checked() {
        assert!(is_account_name("_ada-1") && is_entry_name("Host-1"));
        for bad in ["", "Ada", "1ada", "a.b", "a/b", "ada\n", &"a".repeat(33)] {
            assert!(!is_account_name(bad), "{bad:?}");
        }
        assert!(is_host_name("studio.example.com"));
        for bad in [
            "localhost",
            "10.0.0.1",
            "Studio.example.com",
            "a..b",
            "-a.b",
            "a.b:80",
            "*.a.b",
        ] {
            assert!(!is_host_name(bad), "{bad}");
        }
    }
}
