-- Shared ports (parts 45 and 46). A port has at most one row for each
-- audience: a new share takes the place of what was there. A row that was
-- revoked stays, because the proxy has to know that the port was shared once
-- in this generation.
CREATE TABLE port_grants (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions (id),
    generation BIGINT NOT NULL,
    port BIGINT NOT NULL,
    audience TEXT NOT NULL,
    principals TEXT NOT NULL,
    expires_at BIGINT,
    state TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    revoked_at BIGINT,
    credential_hash TEXT UNIQUE,
    UNIQUE (session_id, port, audience)
);

CREATE TABLE public_link_cookies (
    id_hash TEXT PRIMARY KEY,
    port_grant_id TEXT NOT NULL REFERENCES port_grants (id) ON DELETE CASCADE,
    session_id TEXT NOT NULL REFERENCES sessions (id),
    generation BIGINT NOT NULL,
    port_host TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
);
CREATE INDEX public_link_cookies_grant ON public_link_cookies (port_grant_id);
CREATE INDEX public_link_cookies_session ON public_link_cookies (session_id);
