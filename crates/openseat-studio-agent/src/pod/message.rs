//! What a container of the pod says when it ends. The kubelet keeps it as
//! the message of the container, where the server reads it (KUBE-05, step 9).

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;

/// The file that the kubelet puts into every container for it.
const TERMINATION_LOG: &str = "/dev/termination-log";

/// Says it in the log of the container and in its message.
pub(super) fn say(text: &str) {
    eprintln!("{text}");
    leave(text);
}

/// Says it in the message alone, for a program whose log somebody reads by a
/// machine.
pub(super) fn leave(text: &str) {
    add(Path::new(TERMINATION_LOG), text);
}

/// Adds a line where the file is there. Outside a pod it is not, and it is
/// not made.
fn add(file: &Path, text: &str) {
    if let Ok(mut file) = OpenOptions::new().append(true).open(file) {
        let _ = writeln!(file, "{text}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::tests::TempDir;

    #[test]
    fn lines_are_added_to_a_file_that_is_there() {
        let dir = TempDir::new();
        let file = dir.path().join("termination-log");
        add(&file, "lost");
        assert!(!file.exists());
        std::fs::write(&file, "").unwrap();
        add(&file, "one");
        add(&file, "two");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "one\ntwo\n");
    }
}
