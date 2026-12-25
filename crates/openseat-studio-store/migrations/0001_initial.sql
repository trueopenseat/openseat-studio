-- The tables of stage 1 (DATA-02). Ids are text, times are milliseconds since
-- 1970 in UTC, flags are 0 or 1, JSON is text, hashes are hexadecimal text.
-- Only column types that SQLite and PostgreSQL share are used (DATA-01).

CREATE TABLE meta (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    installation_id TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    serving_version TEXT NOT NULL,
    drain_opened_at BIGINT
);

CREATE TABLE leases (
    name TEXT PRIMARY KEY CHECK (name = 'active_instance'),
    holder TEXT NOT NULL,
    epoch BIGINT NOT NULL,
    acquired_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
);

-- People and how they sign in.

CREATE TABLE users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    display_name TEXT,
    disabled_at BIGINT,
    external_groups TEXT NOT NULL DEFAULT '[]',
    groups_at BIGINT,
    allocated_uid BIGINT UNIQUE,
    created_at BIGINT NOT NULL,
    row_version BIGINT NOT NULL
);

CREATE TABLE login_identities (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    method TEXT NOT NULL,
    account_key TEXT NOT NULL,
    posix_name_proposals TEXT NOT NULL DEFAULT '[]',
    password_hash TEXT,
    one_time_expires_at BIGINT,
    UNIQUE (method, account_key)
);
CREATE INDEX login_identities_user ON login_identities (user_id);

CREATE TABLE user_roles (
    user_id TEXT NOT NULL,
    role TEXT NOT NULL,
    PRIMARY KEY (user_id, role)
);

CREATE TABLE sign_in_sessions (
    id TEXT PRIMARY KEY,
    id_hash TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL,
    method TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    auth_time BIGINT NOT NULL,
    last_active_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    ended_at BIGINT,
    end_reason TEXT,
    proposed_uid BIGINT,
    proposed_gid BIGINT,
    groups TEXT NOT NULL,
    roles TEXT NOT NULL
);
CREATE INDEX sign_in_sessions_user ON sign_in_sessions (user_id);

CREATE TABLE api_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    label TEXT NOT NULL,
    scopes TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    last_used_at BIGINT,
    revoked_at BIGINT
);
CREATE INDEX api_tokens_user ON api_tokens (user_id);

CREATE TABLE device_grants (
    id TEXT PRIMARY KEY,
    device_code_hash TEXT NOT NULL UNIQUE,
    user_code TEXT UNIQUE,
    scopes TEXT NOT NULL,
    label TEXT NOT NULL,
    source_address TEXT NOT NULL,
    state TEXT NOT NULL,
    approver_id TEXT,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    poll_interval BIGINT NOT NULL,
    last_poll_at BIGINT
);

CREATE TABLE sign_in_throttle (
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    failures TEXT NOT NULL,
    PRIMARY KEY (kind, subject)
);

CREATE TABLE flow_steps (
    id_hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    user_id TEXT,
    source_address TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    used_at BIGINT,
    "values" TEXT NOT NULL
);

-- The host accounts of people.

CREATE TABLE identity_pins (
    user_id TEXT NOT NULL,
    backend TEXT NOT NULL,
    uid BIGINT NOT NULL,
    gid BIGINT NOT NULL,
    name TEXT NOT NULL,
    source TEXT NOT NULL,
    pinned_at BIGINT NOT NULL,
    PRIMARY KEY (user_id, backend),
    UNIQUE (backend, uid),
    UNIQUE (backend, name)
);

CREATE TABLE allocated_uid_counter (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    highest_uid BIGINT NOT NULL
);

CREATE TABLE deleted_users (
    user_id TEXT PRIMARY KEY,
    name TEXT,
    deleted_at BIGINT NOT NULL,
    deleting_actor_kind TEXT NOT NULL,
    deleting_actor_id TEXT,
    allocated_uid BIGINT,
    allocated_gid BIGINT,
    home_cleanup_state TEXT NOT NULL,
    home_cleanup_deadline BIGINT NOT NULL,
    home_cleanup TEXT NOT NULL
);

-- Sessions. Foreign keys stand inside this group only.

CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    spec TEXT NOT NULL,
    backend TEXT NOT NULL,
    handle TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL,
    state_reason TEXT NOT NULL,
    generation BIGINT NOT NULL,
    intent TEXT NOT NULL,
    intent_at BIGINT,
    intent_actor TEXT,
    intent_last_error TEXT,
    intent_attempts BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    state_changed_at BIGINT NOT NULL,
    row_version BIGINT NOT NULL
);
CREATE INDEX sessions_owner ON sessions (owner_id);
CREATE INDEX sessions_state ON sessions (state);

CREATE TABLE session_objects (
    session_id TEXT NOT NULL REFERENCES sessions (id),
    generation BIGINT NOT NULL,
    backend TEXT NOT NULL,
    object_name TEXT NOT NULL,
    nonce TEXT,
    needs TEXT NOT NULL,
    start_hooks TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL,
    identity TEXT,
    stop_hooks_started_at BIGINT,
    created_at BIGINT NOT NULL,
    removed_at BIGINT,
    PRIMARY KEY (session_id, generation)
);

CREATE TABLE agent_credentials (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions (id),
    generation BIGINT NOT NULL,
    kind TEXT NOT NULL,
    secret_hash BYTEA NOT NULL,
    lookup BYTEA NOT NULL,
    expires_at BIGINT NOT NULL,
    used_at BIGINT,
    revoked_at BIGINT,
    replaced_by TEXT
);
CREATE INDEX agent_credentials_lookup ON agent_credentials (lookup);
CREATE INDEX agent_credentials_session ON agent_credentials (session_id);

CREATE TABLE session_events (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions (id),
    at BIGINT NOT NULL,
    from_state TEXT,
    to_state TEXT NOT NULL,
    reason TEXT NOT NULL,
    actor_kind TEXT NOT NULL,
    actor TEXT,
    generation BIGINT NOT NULL
);
CREATE INDEX session_events_session ON session_events (session_id);

CREATE TABLE session_startup_log (
    session_id TEXT NOT NULL REFERENCES sessions (id),
    generation BIGINT NOT NULL,
    tail TEXT NOT NULL,
    truncated INTEGER NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (session_id, generation)
);

CREATE TABLE content_cookies (
    id_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    session_id TEXT NOT NULL REFERENCES sessions (id),
    generation BIGINT NOT NULL,
    host_form TEXT NOT NULL,
    port BIGINT,
    sign_in_session_id TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    revoked_at BIGINT,
    revoked_cause TEXT
);
CREATE INDEX content_cookies_session ON content_cookies (session_id);
CREATE INDEX content_cookies_sign_in ON content_cookies (sign_in_session_id);

CREATE TABLE reconcile_findings (
    finding_key TEXT NOT NULL,
    class TEXT NOT NULL,
    first_seen_at BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL,
    listings_seen BIGINT NOT NULL,
    removing_since BIGINT,
    PRIMARY KEY (finding_key, class)
);

-- Requests and records.

CREATE TABLE idempotency_keys (
    principal_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    answer TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (principal_id, operation, key)
);

CREATE TABLE backups (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    directory TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    store_kind TEXT NOT NULL,
    schema_version BIGINT NOT NULL,
    manifest_checksum TEXT NOT NULL
);

CREATE TABLE audit_seq (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    last_seq BIGINT NOT NULL,
    cleanup INTEGER NOT NULL DEFAULT 0
);
INSERT INTO audit_seq (one, last_seq, cleanup) VALUES (1, 0, 0);

CREATE TABLE audit_events (
    id TEXT PRIMARY KEY,
    seq BIGINT NOT NULL UNIQUE,
    created_at BIGINT NOT NULL,
    kind TEXT NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id TEXT,
    subject_kind TEXT NOT NULL,
    subject_id TEXT,
    outcome TEXT NOT NULL,
    reason TEXT,
    request_id TEXT,
    source_addr TEXT,
    detail TEXT NOT NULL
);
CREATE INDEX audit_events_time ON audit_events (created_at);

-- Events are added and never changed, but for the cleanup of the retention.
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
WHEN (SELECT cleanup FROM audit_seq) = 0
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;

CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
WHEN (SELECT cleanup FROM audit_seq) = 0
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
