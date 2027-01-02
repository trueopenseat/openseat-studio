use super::*;
use openseat_studio_store::SqliteStore;
use openseat_studio_types::id::RequestId;
use openseat_studio_types::time::SystemClock;

/// OPS-04: where the sessions go on, one run prepares, and no window opens.
#[tokio::test]
async fn no_window_is_opened_where_the_sessions_go_on() {
    let dir = std::env::temp_dir().join(format!("studio-upgrade-{}", RequestId::new()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("studio.db");
    let config = Config::parse(&format!(
        "[server]\nhost = \"studio.example.com\"\n[store]\npath = \"{}\"\n\
         [content]\ndomain = \"content.example.org\"\n",
        path.display()
    ))
    .unwrap();
    let wait = config.store.busy_timeout.std();
    let store = SqliteStore::open(&path, wait, SystemClock.now()).await;
    let store = AnyStore::Sqlite(store.unwrap());
    let run = async |ask| {
        prepare_as(
            &config,
            &path,
            &store,
            ask,
            &SystemClock,
            Survival::Untouched,
        )
        .await
    };
    assert!(matches!(run(Ask::Nothing).await, Err(Halt::Usage(_))));
    let done = run(Ask::NoBackup).await.unwrap();
    assert_eq!(done.step, Step::Prepared);
    assert!(done.sessions.is_empty());
    let facts = store.shared().facts().await.unwrap();
    assert_eq!(facts.drain_opened_at, None);
    store.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}
