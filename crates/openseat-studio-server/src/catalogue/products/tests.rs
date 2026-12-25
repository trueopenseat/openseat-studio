use super::*;
use crate::catalogue::tests::Host;
use openseat_studio_types::session_type::{BUILT_IN, Definition};

fn definition(name: &str) -> Definition {
    let (_, text) = BUILT_IN.iter().find(|(n, _)| *n == name).unwrap();
    Definition::parse(name, text).unwrap()
}

/// AT-TYPE-06-2: what is missing, out of range or unreadable is told apart.
#[tokio::test]
async fn every_product_of_a_type_is_judged_by_its_range() {
    let host = Host::new();
    let terminal = definition("terminal");
    let products = Products::in_path(host.path());
    assert_eq!(
        products.ask(&terminal).await,
        Installed::Missing("ttyd".into())
    );
    host.program("ttyd", "echo 'ttyd version 1.7.7-40e79c7'");
    assert_eq!(
        products.ask(&terminal).await,
        Installed::Missing("tmux".into())
    );
    host.program("tmux", "echo tmux 2.9");
    let old = products.ask(&terminal).await;
    assert!(matches!(&old, Installed::OutOfRange { found, .. } if found == "2.9"));
    let why = old.verdict(&terminal).unwrap_err();
    assert_eq!(why, "tmux has the version 2.9, not 3.x");

    // A replaced file is seen without a restart.
    host.program("tmux", "echo tmux 3.4-or-so");
    assert_eq!(
        products.ask(&terminal).await,
        Installed::Ready(vec![
            ("ttyd".into(), "1.7.7".into()),
            ("tmux".into(), "3.4".into())
        ])
    );
    host.program("tmux", "echo master # a build without a version");
    let why = products.ask(&terminal).await.verdict(&terminal);
    assert!(why.unwrap_err().contains("tmux cannot be read"));
    host.program("tmux", "echo tmux 3.4; exit 3");
    let failed = products.ask(&terminal).await;
    assert!(matches!(failed, Installed::Failed(..)));
    // A failure is not kept: the next start looks again.
    assert!(!failed.is_kept());
}

/// The commands see the fixed path, an empty home and nothing else.
#[tokio::test]
async fn a_command_has_an_environment_of_its_own() {
    let host = Host::new();
    host.program(
        "code-server",
        "echo secret > \"$HOME/written\" || exit 1\n\
         [ \"$PWD\" = \"$HOME\" ] || exit 2\n\
         n=$(/usr/bin/env | /usr/bin/grep -cvE '^(PATH|HOME|PWD|OLDPWD|SHLVL|_)=')\n\
         [ \"$n\" = 0 ] || exit 3\n\
         echo 4.150.3 abc with Code 1.150.0\necho \"$HOME\" > \"${0%/*}/home\"",
    );
    let products = Products::in_path(host.path());
    let answer = products.ask(&definition("code-server")).await;
    assert_eq!(
        answer,
        Installed::Ready(vec![("code-server".into(), "4.150.3".into())])
    );
    let home = std::fs::read_to_string(host.dir().join("home")).unwrap();
    assert!(!Path::new(home.trim()).exists(), "the home is removed");
}

/// STYP-02: an answer is kept, and people who ask together share a command.
#[tokio::test]
async fn the_command_runs_once_for_one_file() {
    let host = Host::new();
    host.program(
        "code-server",
        "echo x >> \"${0%/*}/runs\"\n/bin/sleep 0.1\necho 4.150.0",
    );
    let products = Products::in_path(host.path());
    let definition = definition("code-server");
    assert_eq!(products.last(&definition), None);
    let answers = tokio::join!(products.ask(&definition), products.ask(&definition));
    assert_eq!(answers.0, answers.1);
    assert!(answers.0.is_kept());
    products.ask(&definition).await;
    assert_eq!(products.last(&definition), Some(answers.0));
    let runs = std::fs::read_to_string(host.dir().join("runs")).unwrap();
    assert_eq!(runs.lines().count(), 1);
}

/// AT-ENVR-02-4: a command that does not answer is no installed product, and
/// the next start asks again.
#[tokio::test(start_paused = true)]
async fn a_command_that_hangs_is_not_believed() {
    let host = Host::new();
    host.program("code-server", "echo 4.150.0\n/bin/sleep 300");
    let products = Products::in_path(host.path());
    let definition = definition("code-server");
    let answer = products.ask(&definition).await;
    assert_eq!(answer, Installed::Unanswered);
    let why = answer.verdict(&definition).unwrap_err();
    assert!(why.contains("still being read"));
    assert_eq!(products.last(&definition), None);
    host.program("code-server", "echo 4.150.0");
    tokio::time::resume();
    assert!(products.ask(&definition).await.is_kept());
}

/// Whether a process runs. One that ended and waits for its parent does not.
fn runs(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|stat| !stat.contains(") Z ") && !stat.contains(") X "))
}

/// Looks until it is so, because a signal takes effect a little later.
async fn until<T>(what: &str, mut look: impl FnMut() -> Option<T>) -> T {
    let looking = async {
        loop {
            if let Some(found) = look() {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let found = timeout(Duration::from_secs(20), looking).await;
    found.unwrap_or_else(|_| panic!("not in time: {what}"))
}

/// A command that is given up ends with everything that it started.
#[tokio::test]
async fn a_command_that_is_given_up_takes_its_children_with_it() {
    let host = Host::new();
    host.program(
        "code-server",
        "/bin/sleep 300 &\necho \"$$ $! end\" > \"${0%/*}/pids\"\nwait",
    );
    let file = host.dir().join("pids");
    let started = until("the command starts", || {
        let text = std::fs::read_to_string(&file).ok()?;
        let pids = text.strip_suffix(" end\n")?;
        Some(pids.split(' ').map(|p| p.parse().unwrap()).collect())
    });
    let command = ["code-server".to_owned()];
    let pids: Vec<u32> = tokio::select! {
        pids = started => pids,
        _ = run(host.path(), &command) => panic!("the command ended by itself"),
    };
    assert_eq!(pids.len(), 2);
    until("both processes end", || {
        pids.iter().all(|pid| !runs(*pid)).then_some(())
    })
    .await;
}

/// Output without an end and without a version does not fill the memory.
#[tokio::test]
async fn much_output_is_read_in_part() {
    let host = Host::new();
    host.program(
        "code-server",
        "/usr/bin/head -c 5000000 /dev/zero\necho 4.150.0",
    );
    let products = Products::in_path(host.path());
    let answer = products.ask(&definition("code-server")).await;
    assert!(matches!(answer, Installed::Failed(..)), "{answer:?}");
}

/// The real products answer as their definitions expect.
#[tokio::test]
#[ignore = "needs code-server, ttyd and tmux in the search path of STUDIO_TEST_PATH"]
async fn the_real_products_are_found() {
    let path = std::env::var("STUDIO_TEST_PATH").unwrap();
    let products = Products::in_path(&path);
    for name in ["code-server", "terminal"] {
        let answer = products.ask(&definition(name)).await;
        assert!(matches!(answer, Installed::Ready(_)), "{answer:?}");
    }
}
