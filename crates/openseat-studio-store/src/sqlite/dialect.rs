//! What SQLite says in its own words.

use super::Database;
use sqlx::QueryBuilder;

/// The first step of the schema, with the guard of the audit log.
pub(super) const INITIAL: &str = concat!(
    include_str!("../../migrations/0001_initial.sql"),
    include_str!("../../migrations/0001_audit_guard.sqlite.sql")
);

/// The text of a step for this engine.
pub(super) fn of_step(sql: &str) -> String {
    sql.to_owned()
}

/// One process has the file, so no step of the schema waits for a table.
pub(super) const WAITED: &[&str] = &[];

/// A change has the whole file already.
pub(super) const HOLD_EVENTS: &str = "SELECT 1";

/// The names of people in events (DATA-05), with the kinds that hold them.
pub(super) const FORGET_NAMES: &str = "UPDATE audit_events
    SET detail = json_replace(detail, '$.name', NULL, '$.account_key', NULL, '$.ssh_user', NULL)
    WHERE seq IN (SELECT seq FROM audit_events
        WHERE created_at < $1
          AND kind IN ('identity.pinned', 'identity.pin_cleared', 'sign_in_session.created',
                       'ssh.connected', 'ssh.refused')
          AND COALESCE(json_extract(detail, '$.name'), json_extract(detail, '$.account_key'),
                       json_extract(detail, '$.ssh_user')) IS NOT NULL
        LIMIT $2)";

/// The counters whose last failure is older than any memory of it.
pub(super) const OLD_COUNTERS: &str = "DELETE FROM sign_in_throttle WHERE (kind, subject) IN
     (SELECT kind, subject FROM sign_in_throttle
      WHERE COALESCE((SELECT MAX(value) FROM json_each(failures)), 0) <= $1 LIMIT $2)";

/// Whether a user has this group.
pub(super) const GROUP_OF_A_USER: &str =
    "SELECT CAST(1 AS BIGINT) FROM users, json_each(users.external_groups)
     WHERE json_each.value = $1 LIMIT 1";

/// Whether another account key of the method has one half of this one.
pub(super) const HALF_OF_A_KEY: &str =
    "SELECT CAST(1 AS BIGINT) FROM login_identities WHERE method = $1 AND account_key <> $2
         AND (substr(account_key, 1, instr(account_key, '|') - 1) = $3
              OR substr(account_key, instr(account_key, '|') + 1) = $4)
     LIMIT 1";

/// Keeps the sessions of one session type.
pub(super) fn session_type_is(query: &mut QueryBuilder<Database>, name: &str) {
    query
        .push(" AND json_extract(spec, '$.session_type') = ")
        .push_bind(name.to_owned());
}
