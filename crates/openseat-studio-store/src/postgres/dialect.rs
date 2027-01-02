//! What Postgres says in its own words.

use super::Database;
use sqlx::QueryBuilder;

/// The first step of the schema, with the guard of the audit log and the
/// column that SQLite has by itself.
pub(super) const INITIAL: &str = concat!(
    include_str!("../../migrations/0001_initial.sql"),
    include_str!("../../migrations/0001_audit_guard.postgres.sql")
);

/// The text of a step for this engine. SQLite compares text by its bytes.
/// Postgres would take the rules of the language that the database was made
/// with, and then a page of names or ids would have another order, and a
/// cursor could skip rows.
pub(super) fn of_step(sql: &str) -> String {
    sql.replace(" TEXT", " TEXT COLLATE \"C\"")
}

/// With these codes the database ends a statement that has waited too long
/// for a table, or that waited for somebody who waited for it. Nothing is
/// wrong with the statement.
pub(super) const WAITED: &[&str] = &["55P03", "40P01"];

/// Takes the tables of the events for a change that will write one. Who waits
/// for them waits here, before the change has done anything.
pub(super) const HOLD_EVENTS: &str = "LOCK TABLE audit_events, audit_seq IN ROW EXCLUSIVE MODE";

/// The names of people in events (DATA-05), with the kinds that hold them.
///
/// The detail is changed as text. A name can hold a zero character, which no
/// function of Postgres reads from JSON, and one such row must not stop the
/// cleanup. The text is the compact form of `serde_json`, in which a quote
/// inside a string has a backslash, so the pattern matches members only.
pub(super) const FORGET_NAMES: &str = r#"UPDATE audit_events
    SET detail = regexp_replace(detail,
        '"(name|account_key|ssh_user)":"([^"\\]|\\.)*"', '"\1":null', 'g')
    WHERE seq IN (SELECT seq FROM audit_events
        WHERE created_at < $1
          AND kind IN ('identity.pinned', 'identity.pin_cleared', 'sign_in_session.created',
                       'ssh.connected', 'ssh.refused')
          AND detail ~ '"(name|account_key|ssh_user)":"'
        LIMIT $2)"#;

/// The counters whose last failure is older than any memory of it.
pub(super) const OLD_COUNTERS: &str = "DELETE FROM sign_in_throttle WHERE (kind, subject) IN
     (SELECT kind, subject FROM sign_in_throttle
      WHERE COALESCE((SELECT MAX(value::bigint)
                      FROM jsonb_array_elements_text(failures::jsonb) AS f (value)), 0) <= $1
      LIMIT $2)";

/// Whether a user has this group. The groups of a user of whom one holds a
/// zero character cannot be read here, and count as none.
pub(super) const GROUP_OF_A_USER: &str = r"SELECT CAST(1 AS BIGINT) FROM users
     WHERE CASE WHEN strpos(external_groups, '\u0000') = 0
                THEN jsonb_exists(external_groups::jsonb, $1) ELSE FALSE END
     LIMIT 1";

/// Whether another account key of the method has one half of this one.
pub(super) const HALF_OF_A_KEY: &str =
    "SELECT CAST(1 AS BIGINT) FROM login_identities WHERE method = $1 AND account_key <> $2
         AND (substr(account_key, 1, greatest(strpos(account_key, '|') - 1, 0)) = $3
              OR substr(account_key, strpos(account_key, '|') + 1) = $4)
     LIMIT 1";

/// Keeps the sessions of one session type, by the text of the member, for
/// the same reason as above. The name of a session type has no quote.
pub(super) fn session_type_is(query: &mut QueryBuilder<Database>, name: &str) {
    query
        .push(r#" AND strpos(spec, '"session_type":"' || "#)
        .push_bind(name.to_owned())
        .push(r#" || '"') > 0"#);
}
