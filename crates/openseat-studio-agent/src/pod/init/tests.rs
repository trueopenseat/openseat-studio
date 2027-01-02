use super::*;
use crate::files::tests::TempDir;
use openseat_studio_types::kubernetes::pod::home as home_of;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

const OBJECT: &str = "abcdefghijklmnop-g1";

fn ids() -> Ids {
    Ids::of_this_process().unwrap()
}

/// This very process as the person, so that everything but the ids of
/// somebody else can be tried.
fn asked(mode: IdentityMode) -> InitPod {
    let now = ids();
    let gid = now.gids[0];
    InitPod {
        mode,
        uid: now.uids[0],
        gid,
        groups: now.groups.into_iter().filter(|g| *g != gid).collect(),
        name: "ada".into(),
        needs_shell: true,
    }
}

/// A pod: an image with a shell and two users, an empty claim and the
/// volumes.
struct Pod {
    dir: TempDir,
    places: Places,
}

impl Pod {
    fn new() -> Self {
        let dir = TempDir::new();
        let at = |name: &str| dir.path().join(name);
        let places = Places {
            image: at("image"),
            claim: at("claim"),
            identity: at("identity"),
            runtime_root: at("run/s"),
            runtime_dir: Some(at("run/s").join(OBJECT)),
        };
        for name in ["image/etc", "image/bin", "claim", "identity", "run"] {
            std::fs::create_dir_all(at(name)).unwrap();
        }
        let pod = Self { dir, places };
        // It would tell that it ran.
        let script = format!("#!/bin/sh\ntouch {}\n", pod.at("ran").display());
        pod.write("image/bin/sh", 0o755, &script);
        pod.write("image/etc/passwd", 0o644, "root:x:0:0:root:/root:/bin/sh\n");
        pod.write("image/etc/group", 0o644, "root:x:0:\n");
        pod
    }

    fn at(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, mode: u32, text: &str) {
        std::fs::write(self.at(name), text).unwrap();
        self.set(name, mode);
    }

    fn set(&self, name: &str, mode: u32) {
        std::fs::set_permissions(self.at(name), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mode(&self, name: &str) -> u32 {
        std::fs::symlink_metadata(self.at(name)).unwrap().mode() & 0o7777
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.at(name)).unwrap()
    }

    /// One start, with what it noted.
    fn start(&self, asked: &InitPod) -> (Step<()>, Vec<String>) {
        let mut notes = Vec::new();
        let done = prepare(asked, &self.places, &mut |note| notes.push(note.to_owned()));
        (done, notes)
    }

    fn refused(&self, asked: &InitPod, exit: InitExit, says: &str) {
        self.failed(asked, exit as u8, says);
    }

    fn failed(&self, asked: &InitPod, code: u8, says: &str) {
        let (done, notes) = self.start(asked);
        let refusal = done.unwrap_err();
        assert_eq!(refusal.code, code, "{}", refusal.text);
        assert!(refusal.text.contains(says), "{}", refusal.text);
        assert_eq!(notes, Vec::<String>::new());
        // The kubelet keeps 4096 bytes of it.
        assert!(refusal.text.ends_with('.') && refusal.text.len() < 1024);
    }
}

/// AT-LNCH-05-3, AT-STOR-02-3.
#[test]
fn the_first_start_makes_what_the_session_needs_and_the_next_keeps_it() {
    let pod = Pod::new();
    let asked = asked(IdentityMode::Allocated);
    for _ in 0..2 {
        assert_eq!(pod.start(&asked), (Ok(()), vec![]));
        for made in ["claim/home", "claim/state"] {
            assert_eq!(pod.mode(made) & 0o777, 0o700, "{made}");
        }
        assert_eq!(pod.mode("run/s"), 0o700);
        assert_eq!(pod.mode(&format!("run/s/{OBJECT}")), 0o700);
        let (uid, gid) = (asked.uid, asked.gid);
        let home = home_of(IdentityMode::Allocated, "ada");
        let own = format!("ada:x:{uid}:{gid}:ada:{}:/bin/sh\n", home.display());
        let passwd = pod.read("identity/passwd");
        assert!(passwd.ends_with(&own), "{passwd}");
        assert!(
            pod.read("identity/group")
                .contains(&format!("ada:x:{gid}:"))
        );
        for file in ["identity/passwd", "identity/group"] {
            assert_eq!(pod.mode(file), 0o444);
        }
        pod.write("claim/home/work", 0o600, "mine");
    }
    assert_eq!(pod.read("claim/home/work"), "mine");
    assert!(!pod.at("ran").exists(), "a program of the image ran");
}

/// AT-LNCH-05-3: bash where the image has it.
#[test]
fn the_shell_is_the_best_one_that_can_be_run() {
    let pod = Pod::new();
    let mut asked = asked(IdentityMode::Allocated);
    pod.write("image/bin/bash", 0o644, "");
    assert_eq!(shell(&pod.places.image), Some("/bin/sh"));
    pod.set("image/bin/bash", 0o755);
    assert_eq!(shell(&pod.places.image), Some("/bin/bash"));
    // AT-LNCH-05-8, the image without a shell.
    std::fs::remove_file(pod.at("image/bin/bash")).unwrap();
    std::fs::remove_file(pod.at("image/bin/sh")).unwrap();
    std::fs::create_dir(pod.at("image/bin/sh")).unwrap();
    pod.refused(&asked, InitExit::NoShell, "/bin/bash");
    assert!(!pod.at("claim/home").exists());
    asked.needs_shell = false;
    assert_eq!(pod.start(&asked).0, Ok(()));
    assert!(pod.read("identity/passwd").ends_with(":/bin/sh\n"));
}

#[test]
fn another_uid_or_gid_is_refused_first() {
    let pod = Pod::new();
    let good = asked(IdentityMode::Allocated);
    let mut other = good.clone();
    other.uid += 1;
    pod.refused(&other, InitExit::IdentityDiffers, "the uid");
    let mut other = good;
    other.gid += 1;
    pod.refused(&other, InitExit::IdentityDiffers, "the gid");
    assert!(!pod.at("claim/home").exists());
}

/// AT-LNCH-05-5, the node without the policy for groups.
#[test]
fn a_group_more_or_less_is_refused_by_its_number() {
    let asked = InitPod {
        mode: IdentityMode::Directory,
        uid: 20001,
        gid: 20002,
        groups: vec![30001, 30002],
        name: "ada".into(),
        needs_shell: false,
    };
    let with = |groups: &[u32]| {
        let now = Ids {
            uids: [20001; 2],
            gids: [20002; 2],
            groups: groups.to_vec(),
        };
        is_expected(&asked, &now).map_err(|r| (r.code, r.text))
    };
    assert_eq!(with(&[30002, 20002, 30001, 30001]), Ok(()));
    assert_eq!(with(&[30001, 30002]), Ok(()));
    let (code, text) = with(&[30001, 30002, 3, 2]).unwrap_err();
    assert_eq!(code, InitExit::IdentityDiffers as u8);
    assert!(
        text.contains(": 2, 3.") && text.contains("/etc/group"),
        "{text}"
    );
    let (code, text) = with(&[30002]).unwrap_err();
    assert_eq!(code, InitExit::IdentityDiffers as u8);
    assert!(
        text.contains("lacks groups of the session: 30001"),
        "{text}"
    );
    for (uids, gids) in [([20001, 5], [20002; 2]), ([20001; 2], [5, 20002])] {
        let groups = vec![30001, 30002];
        assert!(is_expected(&asked, &Ids { uids, gids, groups }).is_err());
    }
}

/// AT-IDEN-07-7: nothing is made on the shared file system.
#[test]
fn a_home_of_the_directory_is_never_made() {
    let pod = Pod::new();
    let asked = asked(IdentityMode::Directory);
    pod.refused(&asked, InitExit::HomeMissing, "claim/ada does not exist");
    assert_eq!(std::fs::read_dir(pod.at("claim")).unwrap().count(), 0);
    std::fs::create_dir(pod.at("claim/ada")).unwrap();
    pod.set("claim/ada", 0o755);
    // The claim belongs to the operator, and nobody writes its root.
    pod.set("claim", 0o555);
    assert_eq!(pod.start(&asked), (Ok(()), vec![]));
    pod.set("claim", 0o755);
    assert_eq!(std::fs::read_dir(pod.at("claim")).unwrap().count(), 1);
    // The group is one of many people there, so it is not repaired either.
    pod.set("claim/ada", 0o770);
    pod.refused(&asked, InitExit::HomeNotOwned, "0770");
    assert_eq!(pod.mode("claim/ada"), 0o770);
}

/// AT-IDEN-06-6 and AT-IDEN-06-8, for the home and the state beside it.
#[test]
fn only_what_the_kubelet_did_is_repaired_and_never_in_silence() {
    let pod = Pod::new();
    let asked = asked(IdentityMode::Allocated);
    pod.start(&asked).0.unwrap();
    for name in ["claim/home", "claim/state"] {
        pod.set(name, 0o2770);
        let (done, notes) = pod.start(&asked);
        assert_eq!(done, Ok(()));
        let path = pod.at(name).display().to_string();
        assert!(notes.len() == 1 && notes[0].contains(&path), "{notes:?}");
        assert_eq!(pod.mode(name), 0o2700);
        assert_eq!(pod.start(&asked), (Ok(()), vec![]));
        pod.set(name, 0o707);
        pod.refused(&asked, InitExit::HomeNotOwned, &path);
        assert_eq!(pod.mode(name), 0o707);
        pod.set(name, 0o700);
    }
}

#[test]
fn a_link_in_the_place_of_the_home_is_refused() {
    let pod = Pod::new();
    std::fs::create_dir(pod.at("elsewhere")).unwrap();
    for (mode, name) in [
        (IdentityMode::Allocated, "claim/home"),
        (IdentityMode::Directory, "claim/ada"),
        (IdentityMode::Allocated, "claim/state"),
    ] {
        let _ = std::fs::remove_dir(pod.at("claim/state"));
        symlink(pod.at("elsewhere"), pod.at(name)).unwrap();
        pod.refused(&asked(mode), InitExit::HomeNotOwned, "is a link");
        std::fs::remove_file(pod.at(name)).unwrap();
    }
    assert_eq!(std::fs::read_dir(pod.at("elsewhere")).unwrap().count(), 0);
}

/// AT-IDEN-06-6: a driver that leaves `fsGroup` out.
#[test]
fn a_claim_that_cannot_be_written_is_refused_by_its_mount() {
    let asked = asked(IdentityMode::Allocated);
    if asked.uid == 0 {
        eprintln!("skipped: root can write everywhere");
        return;
    }
    let pod = Pod::new();
    let mount = format!("{} cannot be written", pod.at("claim").display());
    pod.set("claim", 0o555);
    pod.refused(&asked, InitExit::HomeNotOwned, &mount);
    // Also where the home is there from before.
    pod.set("claim", 0o755);
    pod.start(&asked).0.unwrap();
    pod.set("claim", 0o555);
    pod.refused(&asked, InitExit::HomeNotOwned, &mount);
    pod.set("claim", 0o755);
}

/// Nothing that an image holds stops the start for ever or fills the volume.
#[test]
fn a_strange_account_file_of_the_image_is_refused() {
    let asked = asked(IdentityMode::Allocated);
    let pod = Pod::new();
    let file = pod.at("image/etc/passwd");
    let replaced = |with: &dyn Fn()| {
        std::fs::remove_file(&file).unwrap();
        with();
        pod.failed(&asked, FAILED, "/etc/passwd of the image");
        assert!(!pod.at("identity/passwd").exists());
    };
    let kind = rustix::fs::FileType::Fifo;
    let mode = rustix::fs::Mode::RUSR;
    replaced(&|| rustix::fs::mknodat(rustix::fs::CWD, &file, kind, mode, 0).unwrap());
    replaced(&|| symlink("/dev/zero", &file).unwrap());
    replaced(&|| {
        let long = std::fs::File::create(&file).unwrap();
        long.set_len(MAX_ACCOUNTS + 1).unwrap();
    });
    // No file at all is an image without accounts.
    std::fs::remove_file(&file).unwrap();
    assert_eq!(pod.start(&asked).0, Ok(()));
    assert_eq!(pod.read("identity/passwd").lines().count(), 1);
}

#[test]
fn the_runtime_directory_is_that_of_a_session() {
    let asked = asked(IdentityMode::Allocated);
    let mut pod = Pod::new();
    let root = pod.places.runtime_root.clone();
    for bad in [
        None,
        Some(root.clone()),
        Some(root.join("x")),
        Some(root.join(OBJECT).join("x")),
        Some(root.join("..").join(OBJECT)),
        Some(pod.at(OBJECT)),
    ] {
        pod.places.runtime_dir = bad;
        pod.failed(&asked, FAILED, "OPENSEAT_STUDIO_RUNTIME_DIR");
    }
    assert!(!root.exists());
    pod.places.runtime_dir = Some(root.join(OBJECT));
    symlink(pod.at("claim"), &root).unwrap();
    pod.failed(&asked, FAILED, "is a link");
}
