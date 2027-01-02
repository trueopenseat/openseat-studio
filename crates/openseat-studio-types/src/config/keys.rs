//! Every key of `studio.toml` with its type, its default and the stage that
//! brings it. The reader is driven by this table, so a key cannot be read
//! without standing here.

use crate::names::AGENT_PATH;
use crate::units::{Duration, Size};
use Absent::{Is, Required, Unset};
use Kind::{
    Addresses, Bool, Bytes, Cidrs, CpuShare, Dial, File, Host, Https, Int, Later, Listen,
    Namespace, ObjectName, OneOf, PinnedImage, Quantity, Servers, Span, Subjects, Text, Texts, Url,
    Values, Variables,
};

/// The type of a value (CFG-02).
#[derive(Clone, Copy, Debug)]
pub(super) enum Kind {
    Addresses,
    Bool,
    /// A size of at least so many bytes.
    Bytes(u64),
    /// Blocks of addresses.
    Cidrs,
    CpuShare,
    /// The URL that an agent dials.
    Dial,
    File,
    Host,
    /// A URL with https.
    Https,
    /// A whole number in a range.
    Int(i64, i64),
    /// A key of a later stage, whose only value is its default.
    Later,
    Listen,
    /// A namespace of Kubernetes.
    Namespace,
    /// Another object of Kubernetes.
    ObjectName,
    OneOf(&'static [&'static str]),
    /// An image with its digest.
    PinnedImage,
    /// An amount as Kubernetes writes it.
    Quantity,
    /// One address at least, and 32 at most.
    Servers,
    /// A duration in a range of milliseconds.
    Span(u64, u64),
    /// Subjects of a cluster.
    Subjects,
    Text,
    Texts,
    Url,
    /// A text or a whole number, or a list of them.
    Values,
    /// A table of texts.
    Variables,
}

const CEILINGS: &[&str] = &["off", "owner", "named", "signed_in", "public_link"];

/// Ten years, the end of every duration whose section names none.
const LONGEST: u64 = 315_360_000_000;

impl Kind {
    pub(super) fn needs(self) -> String {
        match self {
            Addresses => "a list of single IP addresses".into(),
            Bool => "true or false".into(),
            Bytes(1) => "a size above zero such as \"64MiB\", with B, KiB, MiB or GiB".into(),
            Bytes(min) => format!(
                "a size of at least \"{}\", with B, KiB, MiB or GiB",
                Size::bytes(min)
            ),
            Cidrs => "a list of address blocks such as \"10.0.0.0/8\", with zeros behind the prefix".into(),
            CpuShare => "a processor count in quotes such as \"2\" or \"0.5\"".into(),
            Dial => format!(
                "a URL with https and the path {AGENT_PATH}, without a user, a query and a fragment"
            ),
            File => "an absolute path in quotes".into(),
            Host => "a host name in lower case, without scheme, port or path".into(),
            Https => "a URL with https".into(),
            Int(min, max) => format!("a whole number from {min} to {max}"),
            Later => "its default".into(),
            Listen => "an address and a port such as \"0.0.0.0:8490\"".into(),
            Namespace => {
                "the name of a namespace: up to 63 lower-case letters, digits and hyphens".into()
            }
            ObjectName => {
                "the name of an object of Kubernetes: lower-case letters, digits, hyphens and dots"
                    .into()
            }
            OneOf(values) => format!("one of \"{}\"", values.join("\", \"")),
            PinnedImage => {
                "an image with its registry and its digest, such as \"registry.example.com/name@sha256:…\""
                    .into()
            }
            Quantity => "a quantity of Kubernetes above zero, such as \"10Gi\"".into(),
            Servers => "a list of 1 to 32 single IP addresses".into(),
            Span(min, max) => {
                let form = "a duration such as \"30s\", with ms, s, m, h or d";
                let max = Duration::shortest(max);
                match min {
                    0 => format!("{form}, up to \"{max}\""),
                    1 => format!("{form}, above zero and up to \"{max}\""),
                    _ => format!("{form}, from \"{}\" to \"{max}\"", Duration::shortest(min)),
                }
            }
            Subjects => {
                "a list of \"user:NAME\", \"group:NAME\" and \"serviceaccount:NAMESPACE/NAME\""
                    .into()
            }
            Text => "text in quotes".into(),
            Texts => "a list of texts".into(),
            Url => "a URL with http or https".into(),
            Values => "a value in quotes, or a list of them; a count is a whole number".into(),
            Variables => "a table of texts".into(),
        }
    }
}

/// What a key is when it is absent.
#[derive(Clone, Copy, Debug)]
pub(super) enum Absent {
    Required,
    Unset,
    /// A TOML value.
    Is(&'static str),
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Key {
    /// The path. An array of tables is written `backends[]`.
    pub path: &'static str,
    pub stage: u8,
    pub kind: Kind,
    pub default: Absent,
}

const fn key(path: &'static str, stage: u8, kind: Kind, default: Absent) -> Key {
    Key {
        path,
        stage,
        kind,
        default,
    }
}

/// The key of a path without positions.
pub(super) fn find(path: &str) -> Option<&'static Key> {
    KEYS.iter().find(|k| k.path == path)
}

/// Whether the path is a table that some key stands in.
pub(super) fn is_table(path: &str) -> bool {
    KEYS.iter().any(|k| {
        k.path
            .strip_prefix(path)
            .is_some_and(|rest| rest.starts_with('.'))
    })
}

/// The names that may stand in a table.
pub(super) fn names_in(table: &str) -> impl Iterator<Item = &'static str> {
    let prefix = if table.is_empty() {
        String::new()
    } else {
        format!("{table}.")
    };
    KEYS.iter().filter_map(move |k| {
        let rest = k.path.strip_prefix(prefix.as_str())?;
        Some(
            rest.split('.')
                .next()
                .unwrap_or(rest)
                .trim_end_matches("[]"),
        )
    })
}

#[rustfmt::skip]
pub(super) const KEYS: &[Key] = &[
    key("server.host", 1, Host, Required),
    key("server.listen", 1, Listen, Is(r#""0.0.0.0:8490""#)),
    key("server.public_port", 1, Int(1, 65535), Is(r#"8490"#)),
    key("server.health_listen", 1, Listen, Is(r#""127.0.0.1:9180""#)),
    key("server.tls_cert", 1, File, Unset),
    key("server.tls_key_file", 1, File, Unset),
    key("server.trusted_proxies", 1, Addresses, Is(r#"[]"#)),
    key("server.data_dir", 1, File, Is(r#""/var/lib/openseat-studio""#)),
    key("server.keys_dir", 1, File, Is(r#""/etc/openseat-studio/keys""#)),
    key("server.allow_insecure_cookies", 1, Bool, Is(r#"false"#)),
    key("store.kind", 1, OneOf(&["sqlite", "postgres"]), Is(r#""sqlite""#)),
    key("store.path", 1, File, Is(r#""/var/lib/openseat-studio/studio.db""#)),
    key("store.url_file", 1, File, Unset),
    key("log.level", 1, OneOf(&["error", "warn", "info", "debug", "trace"]), Is(r#""info""#)),
    key("log.format", 1, OneOf(&["text", "json"]), Is(r#""text""#)),
    key("telemetry.otlp_endpoint", 6, Url, Unset),
    key("backends[].name", 1, Text, Required),
    key("backends[].kind", 1, Text, Required),
    key("backends[].default", 1, Bool, Is(r#"false"#)),
    key("backends[].allow_groups", 1, Texts, Is(r#"[]"#)),
    key("backends[].allow_roles", 1, Texts, Is(r#"[]"#)),
    key("backends[].allow_users", 1, Texts, Is(r#"[]"#)),
    key("backends[].start_timeout", 1, Span(1, LONGEST), Unset),
    key("backends[].runtime", 3, OneOf(&["podman"]), Is(r#""podman""#)),
    key("backends[].container_mode", 3, OneOf(&["rootless"]), Is(r#""rootless""#)),
    key("backends[].canary_user_a", 1, Text, Unset),
    key("backends[].canary_user_b", 1, Text, Unset),
    key("backends[].canary_evidence_max_age", 1, Span(1, LONGEST), Unset),
    key("backends[].identity_mode", 4, OneOf(&["allocated", "directory"]), Is(r#""allocated""#)),
    key("backends[].session_namespace", 4, Namespace, Unset),
    key("backends[].session_service_account", 4, ObjectName, Is(r#""openseat-studio-session-account""#)),
    key("backends[].kubeconfig_file", 4, File, Unset),
    key("backends[].apparmor_profile", 4, Text, Unset),
    key("backends[].kube_context", 4, Text, Unset),
    key("backends[].allow_insecure_skip_tls_verify", 4, Bool, Is(r#"false"#)),
    key("backends[].egress_destinations", 4, Cidrs, Is(r#"[]"#)),
    key("backends[].cluster_cidrs", 4, Cidrs, Is(r#"[]"#)),
    key("backends[].operator_subjects", 4, Subjects, Is(r#"[]"#)),
    key("backends[].allow_insecure_unverified_network_policy", 4, Bool, Is(r#"false"#)),
    key("backends[].agent_image", 4, PinnedImage, Unset),
    key("backends[].ephemeral_storage_limit", 4, Quantity, Is(r#""10Gi""#)),
    key("backends[].directory_user_namespaces", 4, Bool, Is(r#"false"#)),
    key("backends[].require_supplemental_groups_policy", 4, Bool, Is(r#"false"#)),
    key("backends[].storage_class", 4, ObjectName, Unset),
    key("backends[].home_claim_size", 4, Quantity, Is(r#""10Gi""#)),
    key("backends[].shared_home_claim", 4, ObjectName, Unset),
    key("backends[].shared_home_servers", 4, Servers, Unset),
    key("backends[].home_cleanup_grace_period", 4, Span(1, LONGEST), Is(r#""30d""#)),
    key("content.domain", 1, Host, Unset),
    key("content.level", 1, OneOf(&["full", "subdomain", "per-name", "path"]), Is(r#""full""#)),
    key("content.tls_cert", 1, File, Unset),
    key("content.tls_key_file", 1, File, Unset),
    key("content.public_suffix_list", 1, File, Is(r#""/usr/share/publicsuffix/public_suffix_list.dat""#)),
    key("content.allow_insecure_same_origin", 1, Bool, Is(r#"false"#)),
    key("content.auto_resume", 1, Bool, Is(r#"false"#)),
    key("content.websocket_ping_interval", 1, Span(5000, 59000), Is(r#""25s""#)),
    key("content.websocket_recheck_interval", 1, Span(10000, 300000), Is(r#""60s""#)),
    key("auth.methods", 1, Texts, Is(r#"["local"]"#)),
    key("auth.session_idle", 1, Span(300000, 2592000000), Is(r#""12h""#)),
    key("auth.session_max", 1, Span(300000, 2592000000), Is(r#""7d""#)),
    key("auth.token_default_life", 1, Span(1000, 31536000000), Is(r#""30d""#)),
    key("auth.token_max_life", 1, Span(1000, 31536000000), Is(r#""365d""#)),
    key("auth.max_tokens_per_user", 1, Int(1, 1000), Is(r#"50"#)),
    key("auth.device_flow", 1, Bool, Is(r#"true"#)),
    key("auth.device_max_pending", 1, Int(1, 1000), Is(r#"50"#)),
    key("auth.throttle_free_failures", 1, Int(1, 100), Is(r#"5"#)),
    key("auth.throttle_max_delay", 1, Span(1000, 3600000), Is(r#""5m""#)),
    key("auth.throttle_address_failures", 1, Int(1, 10000), Is(r#"20"#)),
    key("auth.local.min_password_length", 1, Int(12, 1024), Is(r#"12"#)),
    key("auth.local.hash_slots", 1, Int(1, 64), Is(r#"2"#)),
    key("auth.local.posix_name_from", 1, OneOf(&["mapping", "login_name"]), Is(r#""mapping""#)),
    key("auth.oidc.mode", 2, OneOf(&["oidc", "oauth2"]), Is(r#""oidc""#)),
    key("auth.oidc.issuer", 2, Https, Unset),
    key("auth.oidc.client_id", 2, Text, Unset),
    key("auth.oidc.client_secret_file", 2, File, Unset),
    key("auth.oidc.scopes", 2, Texts, Is(r#"["openid", "profile"]"#)),
    key("auth.oidc.groups_claim", 2, Text, Is(r#""groups""#)),
    key("auth.oidc.allow_groups", 2, Texts, Is(r#"[]"#)),
    key("auth.oidc.provision", 2, OneOf(&["on_first_sign_in", "preregistered"]), Is(r#""on_first_sign_in""#)),
    key("auth.oidc.posix_name_from", 2, OneOf(&["mapping", "attribute"]), Is(r#""mapping""#)),
    key("auth.oidc.posix_name_claim", 2, Text, Unset),
    key("auth.oidc.uid_claim", 2, Text, Unset),
    key("auth.oidc.gid_claim", 2, Text, Unset),
    key("auth.oidc.http_timeout", 2, Span(1, LONGEST), Is(r#""10s""#)),
    key("auth.oidc.authorization_url", 2, Https, Unset),
    key("auth.oidc.token_url", 2, Https, Unset),
    key("auth.oidc.userinfo_url", 2, Https, Unset),
    key("auth.oidc.subject_field", 2, Text, Is(r#""sub""#)),
    key("auth.pam.broker_timeout", 2, Span(1, LONGEST), Is(r#""20s""#)),
    key("auth.pam.allow_groups", 2, Texts, Is(r#"[]"#)),
    key("auth.pam.provision", 2, OneOf(&["on_first_sign_in", "preregistered"]), Is(r#""on_first_sign_in""#)),
    key("auth.saml.idp_metadata", 6, Later, Unset),
    key("auth.saml.sp_entity_id", 6, Later, Unset),
    key("auth.saml.sp_decryption_key_file", 6, Later, Unset),
    key("auth.saml.sp_signing_key_file", 6, Later, Unset),
    key("auth.saml.name_id_format", 6, Later, Is(r#""persistent""#)),
    key("auth.saml.subject_attribute", 6, Later, Unset),
    key("auth.saml.groups_attribute", 6, Later, Unset),
    key("auth.saml.allow_groups", 6, Later, Is(r#"[]"#)),
    key("auth.saml.provision", 6, Later, Is(r#""on_first_sign_in""#)),
    key("auth.saml.posix_name_from", 6, Later, Is(r#""mapping""#)),
    key("auth.saml.posix_name_attribute", 6, Later, Unset),
    key("auth.saml.uid_attribute", 6, Later, Unset),
    key("auth.saml.gid_attribute", 6, Later, Unset),
    key("auth.header.user_header", 2, Text, Is(r#""X-OpenSeat-Studio-User""#)),
    key("auth.header.groups_header", 2, Text, Is(r#""X-OpenSeat-Studio-Groups""#)),
    key("auth.header.groups_separator", 2, Text, Is(r#"",""#)),
    key("auth.header.proxy_secret_file", 2, File, Unset),
    key("auth.header.sign_out_url", 2, Https, Unset),
    key("auth.header.allow_groups", 2, Texts, Is(r#"[]"#)),
    key("auth.header.provision", 2, OneOf(&["on_first_sign_in", "preregistered"]), Is(r#""on_first_sign_in""#)),
    key("auth.header.posix_name_from", 2, OneOf(&["mapping", "attribute", "login_name"]), Is(r#""mapping""#)),
    key("auth.header.posix_name_header", 2, Text, Unset),
    key("auth.ldap.url", 6, Text, Unset),
    key("auth.ldap.starttls", 6, Bool, Is(r#"true"#)),
    key("auth.ldap.allow_insecure_ldap", 6, Bool, Is(r#"false"#)),
    key("auth.ldap.ca_cert", 6, File, Unset),
    key("auth.ldap.bind_dn", 6, Text, Unset),
    key("auth.ldap.bind_password_file", 6, File, Unset),
    key("auth.ldap.mode", 6, OneOf(&["search", "template"]), Is(r#""search""#)),
    key("auth.ldap.user_base", 6, Text, Unset),
    key("auth.ldap.user_filter", 6, Text, Unset),
    key("auth.ldap.user_dn_template", 6, Text, Unset),
    key("auth.ldap.subject_attribute", 6, Text, Is(r#""entryUUID""#)),
    key("auth.ldap.posix_name_attribute", 6, Text, Is(r#""uid""#)),
    key("auth.ldap.uid_number_attribute", 6, Text, Unset),
    key("auth.ldap.gid_number_attribute", 6, Text, Unset),
    key("auth.ldap.groups_from", 6, OneOf(&["memberof", "search"]), Is(r#""memberof""#)),
    key("auth.ldap.group_base", 6, Text, Unset),
    key("auth.ldap.group_filter", 6, Text, Unset),
    key("auth.ldap.nested_groups", 6, Bool, Is(r#"false"#)),
    key("auth.ldap.allow_groups", 6, Texts, Is(r#"[]"#)),
    key("auth.ldap.provision", 6, OneOf(&["on_first_sign_in", "preregistered"]), Is(r#""on_first_sign_in""#)),
    key("auth.ldap.posix_name_from", 6, OneOf(&["mapping", "attribute", "login_name"]), Is(r#""attribute""#)),
    key("auth.ldap.timeout", 6, Span(1, LONGEST), Is(r#""10s""#)),
    key("auth.ldap.page_size", 6, Int(1, 10000), Is(r#"500"#)),
    key("identity.lookup_timeout", 1, Span(1000, 60000), Is(r#""5s""#)),
    key("identity.allocated_uid_min", 1, Int(65536, 2147483647), Is(r#"2100000000"#)),
    key("identity.allocated_uid_max", 1, Int(65536, 2147483647), Is(r#"2109999999"#)),
    key("identity.mapping[].method", 1, Text, Required),
    key("identity.mapping[].subject", 1, Text, Required),
    key("identity.mapping[].account", 1, Text, Required),
    key("agent.activity_interval", 1, Span(1000, LONGEST), Is(r#""30s""#)),
    key("agent.connect_timeout", 1, Span(1, LONGEST), Is(r#""120s""#)),
    key("agent.credential_max_age", 1, Span(1, LONGEST), Is(r#""7d""#)),
    key("agent.credential_rotate_interval", 1, Span(1, LONGEST), Is(r#""6h""#)),
    key("agent.heartbeat_interval", 1, Span(1000, LONGEST), Is(r#""10s""#)),
    key("agent.heartbeat_misses", 1, Int(2, 10), Is(r#"3"#)),
    key("agent.launch_token_ttl", 1, Span(1, LONGEST), Is(r#""15m""#)),
    key("agent.log_ring_bytes", 1, Bytes(65536), Is(r#""4MiB""#)),
    key("agent.max_message", 1, Bytes(65536), Is(r#""4MiB""#)),
    key("agent.max_streams", 1, Int(1, 4096), Is(r#"256"#)),
    key("agent.ports_interval", 1, Span(1000, LONGEST), Is(r#""5s""#)),
    key("agent.reconnect_grace", 1, Span(1, LONGEST), Is(r#""120s""#)),
    key("agent.unix_socket", 1, File, Is(r#""/run/openseat-studio/agent/agent.sock""#)),
    key("agent.trust_anchor", 4, File, Unset),
    key("agent.url", 4, Dial, Unset),
    key("lifecycle.adopt_wait", 1, Span(5000, 3600000), Is(r#""60s""#)),
    key("lifecycle.capabilities_ttl", 1, Span(0, LONGEST), Is(r#""60s""#)),
    key("lifecycle.delete_timeout", 1, Span(1, LONGEST), Is(r#""120s""#)),
    key("lifecycle.gc_grace", 1, Span(0, 604800000), Is(r#""5m""#)),
    key("lifecycle.lease_ttl", 1, Span(6000, 600000), Is(r#""30s""#)),
    key("lifecycle.lost_grace", 1, Span(1, LONGEST), Is(r#""60s""#)),
    key("lifecycle.max_active_per_user", 1, Int(0, 1000000), Is(r#"3"#)),
    key("lifecycle.orphan_action", 1, OneOf(&["report", "remove"]), Is(r#""report""#)),
    key("lifecycle.orphan_grace", 1, Span(0, 2592000000), Is(r#""1h""#)),
    key("lifecycle.pending_timeout", 1, Span(1, LONGEST), Is(r#""60s""#)),
    key("lifecycle.reconcile_interval", 1, Span(5000, 3600000), Is(r#""30s""#)),
    key("lifecycle.reconcile_mode", 1, OneOf(&["apply", "dry_run"]), Is(r#""apply""#)),
    key("lifecycle.start_timeout", 1, Span(1, LONGEST), Is(r#""300s""#)),
    key("lifecycle.startup_log_bytes", 1, Bytes(1), Is(r#""256KiB""#)),
    key("lifecycle.stop_grace", 1, Span(1, LONGEST), Is(r#""30s""#)),
    key("lifecycle.stop_timeout", 1, Span(1, LONGEST), Is(r#""120s""#)),
    key("lifecycle.tombstone_retention", 1, Span(1, LONGEST), Is(r#""7d""#)),
    key("session_types.enabled", 1, Texts, Is(r#"[]"#)),
    key("session_types.code_server_ai_chat", 1, Bool, Is(r#"false"#)),
    key("session_types.repository_features", 5, Later, Is(r#"[]"#)),
    key("extensions.gallery_url", 1, Url, Unset),
    key("extensions.allow_list", 1, Texts, Is(r#"[]"#)),
    key("presets[].name", 1, Text, Required),
    key("presets[].title", 1, Text, Unset),
    key("presets[].base", 1, Text, Required),
    key("presets[].session_types", 1, Texts, Required),
    key("presets[].resource_profiles", 1, Texts, Required),
    key("presets[].principals", 1, Texts, Is(r#"[]"#)),
    key("presets[].default_session_type", 1, Text, Unset),
    key("presets[].default_resource_profile", 1, Text, Unset),
    key("presets[].idle_timeout", 2, Span(1, LONGEST), Unset),
    key("presets[].max_lifetime", 2, Span(1, LONGEST), Unset),
    key("presets[].repositories", 5, Later, Is(r#"false"#)),
    key("profiles[].name", 1, Text, Required),
    key("profiles[].cpu", 1, CpuShare, Unset),
    key("profiles[].memory", 1, Bytes(1), Unset),
    key("profiles[].processes", 1, Int(16, 2147483647), Unset),
    key("limits.max_cpu", 1, CpuShare, Unset),
    key("limits.max_memory", 1, Bytes(1), Unset),
    key("limits.max_processes", 1, Int(16, 2147483647), Unset),
    key("idle.idle_timeout", 2, Span(1, LONGEST), Unset),
    key("idle.max_lifetime", 2, Span(1, LONGEST), Unset),
    key("idle.warning_lead", 2, Span(1, LONGEST), Is(r#""5m""#)),
    key("idle.keep_alive_step", 2, Span(1, LONGEST), Is(r#""1h""#)),
    key("idle.keep_alive_max_steps", 2, Int(1, 2147483647), Is(r#"3"#)),
    key("idle.cpu_busy_percent", 2, Int(1, 2147483647), Is(r#"5"#)),
    key("sharing.default_ceiling", 3, OneOf(CEILINGS), Is(r#""owner""#)),
    key("sharing.group_ceilings", 3, Texts, Is(r#"[]"#)),
    key("sharing.max_grants_per_session", 3, Int(1, 1024), Is(r#"64"#)),
    key("sharing.public_link_default_expiry", 3, Span(1000, LONGEST), Is(r#""24h""#)),
    key("sharing.public_link_max_expiry", 3, Span(1000, LONGEST), Is(r#""7d""#)),
    key("sharing.public_link_requests_per_minute_per_link", 3, Int(1, 100000), Is(r#"600"#)),
    key("sharing.public_link_requests_per_minute_per_source", 3, Int(1, 100000), Is(r#"300"#)),
    key("ssh.enabled", 3, Bool, Is(r#"true"#)),
    key("ssh.agent_forwarding", 3, Bool, Is(r#"false"#)),
    key("ssh.allow_direct_tcpip", 3, Bool, Is(r#"true"#)),
    key("ssh.max_connections_per_session", 3, Int(1, 256), Is(r#"8"#)),
    key("ssh.max_channels_per_connection", 3, Int(1, 1024), Is(r#"32"#)),
    key("ssh.auth_timeout", 3, Span(1000, 600000), Is(r#""30s""#)),
    key("ssh.idle_timeout", 3, Span(1, LONGEST), Unset),
    key("repositories.enabled", 5, Later, Is(r#"false"#)),
    key("repositories.allowed_hosts", 5, Later, Is(r#"[]"#)),
    key("repositories.clone_timeout", 5, Later, Is(r#""10m""#)),
    key("repositories.max_clone_size", 5, Later, Is(r#""10Gi""#)),
    key("repositories.credential_ttl", 5, Later, Is(r#""15m""#)),
    key("repositories.allow_stored_credentials", 5, Later, Is(r#"false"#)),
    key("repositories.feature_allowlist", 5, Later, Is(r#"[]"#)),
    key("repositories.allow_local_features", 5, Later, Is(r#"true"#)),
    key("repositories.require_frozen_lockfile", 5, Later, Is(r#"true"#)),
    key("builds.enabled", 5, Later, Is(r#"true"#)),
    key("builds.builder_image", 5, Later, Unset),
    key("builds.resolver", 5, Later, Is(r#""devcontainers-cli""#)),
    key("builds.executor", 5, Later, Is(r#""podman-buildah""#)),
    key("builds.network_destinations", 5, Later, Is(r#"[]"#)),
    key("builds.build_timeout", 5, Later, Is(r#""60m""#)),
    key("builds.lifecycle_timeout", 5, Later, Is(r#""30m""#)),
    key("builds.max_concurrent_builds", 5, Later, Is(r#"2"#)),
    key("builds.image_retention", 5, Later, Is(r#""30d""#)),
    key("session_types.operator_definitions_dir", 6, File, Is(r#""/etc/openseat-studio/session-types.d""#)),
    key("session_types.scripts_enabled", 6, Bool, Is(r#"false"#)),
    key("policy.policy_version", 6, Int(0, 4_294_967_295), Unset),
    key("policy.rules[].id", 6, Text, Unset),
    key("policy.rules[].effect", 6, OneOf(&["permit", "forbid"]), Unset),
    key("policy.rules[].reason", 6, Text, Unset),
    key("policy.rules[].user", 6, Values, Unset),
    key("policy.rules[].groups", 6, Values, Unset),
    key("policy.rules[].roles", 6, Values, Unset),
    key("policy.rules[].session_type", 6, Values, Unset),
    key("policy.rules[].environment_kind", 6, Values, Unset),
    key("policy.rules[].preset", 6, Values, Unset),
    key("policy.rules[].repository", 6, Values, Unset),
    key("policy.rules[].backend", 6, Values, Unset),
    key("policy.rules[].backend_kind", 6, Values, Unset),
    key("policy.rules[].profile", 6, Values, Unset),
    key("policy.rules[].profile.cpu", 6, Values, Unset),
    key("policy.rules[].profile.memory", 6, Values, Unset),
    key("policy.rules[].profile.processes", 6, Values, Unset),
    key("hooks.hooks_version", 6, Int(0, 4_294_967_295), Unset),
    key("hooks.start[].command", 6, Texts, Unset),
    key("hooks.start[].env", 6, Variables, Unset),
    key("hooks.start[].cwd", 6, OneOf(&["home", "workspace"]), Unset),
    key("hooks.start[].timeout", 6, Span(1_000, 300_000), Is(r#""30s""#)),
    key("hooks.start[].on_failure", 6, OneOf(&["fail", "warn"]), Is(r#""fail""#)),
    key("hooks.stop[].command", 6, Texts, Unset),
    key("hooks.stop[].env", 6, Variables, Unset),
    key("hooks.stop[].cwd", 6, OneOf(&["home", "workspace"]), Unset),
    key("hooks.stop[].timeout", 6, Span(1_000, 300_000), Is(r#""30s""#)),
    key("hooks.stop[].on_failure", 6, OneOf(&["fail", "warn"]), Is(r#""warn""#)),
    key("backends[].executable", 6, File, Unset),
    key("backends[].agent_carrier", 6, OneOf(&["unix_socket", "url"]), Is(r#""unix_socket""#)),
    key("backends[].external_args", 6, Texts, Is(r#"[]"#)),
    key("retention.audit", 1, Span(2592000000, LONGEST), Is(r#""400d""#)),
    key("retention.audit_hold", 1, Bool, Is(r#"false"#)),
    key("retention.sign_in_session_tombstone", 1, Span(604800000, 31536000000), Is(r#""30d""#)),
    key("retention.token_tombstone", 1, Span(604800000, 31536000000), Is(r#""30d""#)),
    key("retention.deleted_user_name", 1, Span(2592000000, LONGEST), Is(r#""400d""#)),
    key("store.busy_timeout", 1, Span(1000, 60000), Is(r#""5s""#)),
    key("store.max_connections", 1, Int(3, 100), Is(r#"10"#)),
    key("log.request_id", 1, Bool, Is(r#"true"#)),
    key("telemetry.protocol", 6, OneOf(&["grpc", "http"]), Is(r#""grpc""#)),
    key("auth.oidc.group_map[].group", 2, Text, Required),
    key("auth.oidc.group_map[].role", 2, Text, Required),
    key("auth.pam.group_map[].group", 2, Text, Required),
    key("auth.pam.group_map[].role", 2, Text, Required),
    key("auth.header.group_map[].group", 2, Text, Required),
    key("auth.header.group_map[].role", 2, Text, Required),
    key("auth.saml.group_map[].group", 6, Later, Required),
    key("auth.saml.group_map[].role", 6, Later, Required),
    key("auth.ldap.group_map[].group", 6, Text, Required),
    key("auth.ldap.group_map[].role", 6, Text, Required),
];
