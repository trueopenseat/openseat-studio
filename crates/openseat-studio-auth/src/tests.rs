//! The acceptance cases of sign-in, tokens and users, at the level of
//! [`Auth`]. What a case says of cookies, headers and pages is proved where
//! those are made.

use super::*;
use openseat_studio_store::SqliteStore;
use openseat_studio_store::model::{Page, User};
use openseat_studio_types::authz::Scope;
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::{ExternalIdentity, SignInMethod};
use openseat_studio_types::time::{FakeClock, Timestamp};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering::SeqCst};

mod flows;
mod ldap;
mod people;
mod review;
mod sign_ins;
mod throttles;

const BASE: &str = "[server]\nhost = \"studio.example.com\"\n\
    [content]\ndomain = \"content.example.org\"\n";
const PASSWORD: &str = "a good password";
const START: i64 = 1_700_000_000;

/// A Studio on a store of its own.
struct Studio {
    dir: PathBuf,
    store: SqliteStore,
    auth: Auth,
    clock: Arc<FakeClock>,
    /// A second view of the database, to see what is stored.
    rows: SqlitePool,
    /// The events up to this one belong to what a test prepared.
    seen: AtomicI64,
}

/// An event as a test compares it: outcome, reason, actor and subject.
type Event = (String, Option<String>, Option<String>, Option<String>);

impl Studio {
    async fn new() -> Self {
        Self::with("").await
    }

    async fn with(auth_keys: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("studio-auth-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&dir).unwrap();
        let clock = Arc::new(FakeClock::at(Timestamp::from_millis(START * 1000)));
        Self::open(dir, clock, auth_keys).await
    }

    async fn open(dir: PathBuf, clock: Arc<FakeClock>, auth_keys: &str) -> Self {
        let file = dir.join("studio.db");
        let store = SqliteStore::open(&file, Duration::from_secs(5), clock.now())
            .await
            .unwrap();
        let rows = SqlitePool::connect_with(SqliteConnectOptions::new().filename(&file))
            .await
            .unwrap();
        let auth = Auth::new(
            Arc::new(config(auth_keys)),
            Arc::new(store.clone()),
            clock.clone(),
        );
        Self {
            dir,
            store,
            auth,
            clock,
            rows,
            seen: AtomicI64::new(0),
        }
    }

    /// Stops the Studio and starts it again on the same store.
    async fn restart(self, auth_keys: &str) -> Self {
        self.rows.close().await;
        self.store.close().await;
        let new = Self::open(self.dir.clone(), self.clock.clone(), auth_keys).await;
        std::mem::forget(self);
        new
    }

    fn at(&self, seconds: i64) {
        self.clock
            .set(Timestamp::from_millis((START + seconds) * 1000));
    }

    /// A user whose password is [`PASSWORD`].
    async fn person(&self, name: &str) -> User {
        self.enrol(NewUser::local(name)).await
    }

    async fn enrol(&self, new: NewUser) -> User {
        let name = new.name.clone();
        let made = self.auth.create_user(new, By::command()).await.unwrap();
        let step = self.step(&name, &made.one_time.unwrap().0).await;
        let done = self
            .auth
            .finish_password_change(&step, Secret::new(PASSWORD), None, origin("192.0.2.200"))
            .await
            .unwrap();
        // The tests of sign-ins begin with none.
        self.auth
            .sign_out(&done.cookie, false, origin("192.0.2.200"))
            .await
            .unwrap();
        made.user
    }

    /// The forced change that a one-time password opens.
    async fn step(&self, name: &str, one_time: &Secret) -> Secret {
        match self
            .auth
            .sign_in_local(
                name,
                one_time.clone(),
                Browser::default(),
                origin("192.0.2.200"),
            )
            .await
            .unwrap()
        {
            SignIn::ChangePassword { step } => step,
            SignIn::Done(_) => panic!("a one-time password signed somebody in"),
        }
    }

    async fn try_in(&self, name: &str, password: &str, from: &str) -> Result<SignedIn, Error> {
        let password = Secret::new(password);
        match self
            .auth
            .sign_in_local(name, password, Browser::default(), origin(from))
            .await?
        {
            SignIn::Done(done) => Ok(done),
            SignIn::ChangePassword { .. } => panic!("a one-time password"),
        }
    }

    async fn sign_in(&self, name: &str) -> SignedIn {
        self.try_in(name, PASSWORD, "192.0.2.201").await.unwrap()
    }

    /// A person in a browser.
    async fn browser(&self, name: &str) -> Admitted {
        self.admitted(&self.sign_in(name).await.cookie).await
    }

    async fn admitted(&self, cookie: &Secret) -> Admitted {
        self.auth.admit_cookie(cookie).await.unwrap()
    }

    async fn is_out(&self, cookie: &Secret) -> bool {
        match self.auth.admit_cookie(cookie).await {
            Ok(_) => false,
            Err(e) => e.code == ErrorCode::AuthSessionExpired,
        }
    }

    /// The events of a kind, oldest first.
    async fn events(&self, kind: &str) -> Vec<Event> {
        sqlx::query_as(
            "SELECT outcome, reason, actor_id, subject_id FROM audit_events
             WHERE kind = ? AND seq > ? ORDER BY seq",
        )
        .bind(kind.to_owned())
        .bind(self.seen.load(SeqCst))
        .fetch_all(&self.rows)
        .await
        .unwrap()
    }

    /// The reasons of the events of a kind with an outcome.
    async fn reasons(&self, kind: &str, outcome: &str) -> Vec<String> {
        let events = self.events(kind).await;
        let events = events.into_iter().filter(|(o, ..)| o == outcome);
        events.map(|(_, r, ..)| r.unwrap_or_default()).collect()
    }

    /// Leaves the events so far out of what [`Studio::events`] gives.
    async fn forget_events(&self) {
        let last = self.count("SELECT MAX(seq) FROM audit_events").await;
        self.seen.store(last, SeqCst);
    }

    async fn count(&self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.rows).await.unwrap()
    }

    /// The failures that the counter of a kind and subject holds.
    async fn failures(&self, kind: &str, subject: &str) -> usize {
        let text: Option<String> = sqlx::query_scalar(
            "SELECT failures FROM sign_in_throttle WHERE kind = ? AND subject = ?",
        )
        .bind(kind.to_owned())
        .bind(subject.to_owned())
        .fetch_optional(&self.rows)
        .await
        .unwrap();
        text.map_or(0, |t| t.split(',').filter(|p| p.trim() != "[]").count())
    }

    /// Everything that the files of the database hold.
    fn bytes(&self) -> Vec<u8> {
        let mut all = Vec::new();
        for entry in std::fs::read_dir(&self.dir).unwrap() {
            all.extend(std::fs::read(entry.unwrap().path()).unwrap());
        }
        all
    }

    fn holds(&self, text: &str) -> bool {
        let bytes = self.bytes();
        bytes.windows(text.len()).any(|w| w == text.as_bytes())
    }
}

impl Drop for Studio {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn config(auth_keys: &str) -> Config {
    Config::parse(&format!("{BASE}[auth]\n{auth_keys}\n")).unwrap()
}

fn origin(address: &str) -> Origin {
    Origin {
        address: address.parse().unwrap(),
        request_id: RequestId::new(),
    }
}

fn here() -> Origin {
    origin("192.0.2.1")
}

fn scopes(all: &[Scope]) -> BTreeSet<Scope> {
    all.iter().copied().collect()
}

/// The code of a refusal, and how long it says to wait.
fn refusal<T>(result: Result<T, Error>) -> (ErrorCode, Option<u64>) {
    let error = result.err().unwrap();
    (error.code, error.retry_after)
}

fn code<T>(result: Result<T, Error>) -> ErrorCode {
    result.err().unwrap().code
}

fn id(user: &User) -> Option<String> {
    Some(user.id.to_string())
}
