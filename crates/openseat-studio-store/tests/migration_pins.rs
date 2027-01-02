// The sums of the migrations are from the Hub,
// `crates/openseat-store/tests/sqlite_pins.rs` at
// 489131b37549fe6f0b7360abc048ff3f370f41a9. What else is pinned there is
// left out.

//! A file of a migration is never changed after a release contains it
//! (DATA-03): a store that has applied it would differ from a new one, and
//! nothing would say so.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

/// As `sha256sum *` in the directory of the migrations writes them.
const PINS: &str = "
60b5205b3e239213086b2f0490b47e268fc0408c933ad04b7ad1ac622ecafc12  0001_audit_guard.postgres.sql
9b8b1db2f1a92a176efb58c58598479af98f690601bf109358c22f2802564c93  0001_audit_guard.sqlite.sql
f3e0bc127e82f691176a06a6bb688fa4313c0b47f8007b1623298faffaa010ff  0001_initial.sql
ab5831c1d11215a15d6fcaf91cde6bf111bc01904a597988ce3edd21571dc027  0002_start_mark.sql
78171da59a267bb89d285e108c4f8c271dd74fe83b71b338f45b4e727a705e46  0003_sharing.sql
7a38e6a9b9e2fc0f7c96575c8f1a24e97ad3fc62bd7faf39ba19c22e2865afe0  0004_key_fingerprint.sql
cf57b5b2b8f60bae4528cfe2f386f7c26bea6c5f656d6b2f19d9e984d1b87533  0005_script_result.sql
e672a633f6a145e7e0fad51220a4676c716b8ca919c9d1de29c7f58c4ce313c7  0006_network_evidence.sql
267220e589a069659370faf992ce791125de007f512caa83cb0eae13726028e3  0007_homes.sql
";

#[test]
fn no_migration_has_changed() {
    let pins: BTreeMap<String, String> = PINS
        .lines()
        .filter_map(|line| line.split_once("  "))
        .map(|(sum, file)| (file.to_owned(), sum.to_owned()))
        .collect();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let found: BTreeMap<String, String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let sum = Sha256::digest(std::fs::read(entry.path()).unwrap());
            let file = entry.file_name().into_string().unwrap();
            (file, format!("{sum:x}"))
        })
        .collect();
    let mut wrong = Vec::new();
    for (file, sum) in &found {
        match pins.get(file) {
            Some(pin) if pin == sum => {}
            Some(_) => wrong.push(format!("{file} has changed")),
            None => wrong.push(format!(
                "{file} has no line here, which is \"{sum}  {file}\""
            )),
        }
    }
    let gone = pins.keys().filter(|file| !found.contains_key(*file));
    wrong.extend(gone.map(|file| format!("{file} is gone")));
    assert!(
        wrong.is_empty(),
        "{}.\nA store that has applied a migration does not apply it again. Put the file back \
         as it was and write a new step. Only before the first release may a line here change.",
        wrong.join(", ")
    );
}
