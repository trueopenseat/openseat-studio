//! A database for one test on the Postgres server of the tests.
//!
//! `OPENSEAT_TEST_POSTGRES_URL` holds the address of an account that may make
//! databases and roles, and `scripts/postgres-tests.sh` starts a server.
//! Without it each test says that it was skipped, and with
//! `OPENSEAT_TEST_POSTGRES_REQUIRED` it fails.
#![allow(dead_code)] // Each test file uses a part.

use sqlx::{AssertSqlSafe, Connection, Executor, PgConnection};
use std::io::Write;

/// A database with an owner that has no other right, and a password that must
/// be shown nowhere.
pub struct Database {
    admin: String,
    pub name: String,
    pub password: String,
}

impl Database {
    pub async fn new() -> Option<Self> {
        let Ok(admin) = std::env::var("OPENSEAT_TEST_POSTGRES_URL") else {
            assert!(
                std::env::var_os("OPENSEAT_TEST_POSTGRES_REQUIRED").is_none(),
                "OPENSEAT_TEST_POSTGRES_URL has to name a Postgres server"
            );
            // Past the capture of the test runner.
            let test = std::thread::current();
            let line = format!(
                "SKIPPED, no Postgres in OPENSEAT_TEST_POSTGRES_URL: {}\n",
                test.name().unwrap_or("?")
            );
            let _ = std::io::stderr().write_all(line.as_bytes());
            return None;
        };
        let made = Self {
            admin,
            name: format!("studio_{}", uuid::Uuid::now_v7().simple()),
            password: format!("marker{}", uuid::Uuid::new_v4().simple()),
        };
        let Self { name, password, .. } = &made;
        made.run(&format!("CREATE ROLE {name} LOGIN PASSWORD '{password}'"))
            .await;
        made.run(&format!(
            "CREATE DATABASE {name} OWNER {name} TEMPLATE template0 ENCODING 'UTF8'"
        ))
        .await;
        Some(made)
    }

    pub async fn run(&self, sql: &str) {
        let mut admin = PgConnection::connect(&self.admin).await.unwrap();
        admin.execute(AssertSqlSafe(sql.to_owned())).await.unwrap();
        admin.close().await.unwrap();
    }

    /// Runs a statement in the database itself.
    pub async fn inside(&self, sql: &str) {
        let mut own = PgConnection::connect(&self.url()).await.unwrap();
        own.execute(AssertSqlSafe(sql.to_owned())).await.unwrap();
        own.close().await.unwrap();
    }

    pub fn url(&self) -> String {
        let query = self.admin.split_once('?').map_or("", |(_, query)| query);
        let Self { name, password, .. } = self;
        format!(
            "postgres://{name}:{password}@{}/{name}?{query}",
            self.address()
        )
    }

    /// The host and the port of the server.
    pub fn address(&self) -> &str {
        let base = self.admin.split('?').next().unwrap();
        &base[base.rfind('@').unwrap() + 1..base.rfind('/').unwrap()]
    }

    /// Ends every connection, and takes new ones or not.
    pub async fn cut(&self, open: bool) {
        let name = &self.name;
        self.run(&format!("ALTER DATABASE {name} ALLOW_CONNECTIONS {open}"))
            .await;
        self.run(&format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{name}'"
        ))
        .await;
    }

    /// Nothing that a program said has the password in it.
    pub fn is_not_in(&self, said: &str) {
        assert!(!said.contains(&self.password), "the password is shown");
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let runtime = tokio::runtime::Runtime::new().unwrap();
                runtime.block_on(async {
                    let name = &self.name;
                    self.run(&format!("DROP DATABASE {name} WITH (FORCE)"))
                        .await;
                    self.run(&format!("DROP ROLE {name}")).await;
                });
            });
        });
    }
}
