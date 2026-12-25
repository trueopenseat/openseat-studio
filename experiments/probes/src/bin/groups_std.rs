//! Compiles only with the feature `std-groups`, and shows whether the
//! standard library offers supplementary groups on a stable toolchain.
#[cfg(feature = "std-groups")]
fn main() {
    use std::os::unix::process::CommandExt;
    let _ = std::process::Command::new("/usr/bin/id")
        .uid(1)
        .gid(1)
        .groups(&[1, 2])
        .status();
}
#[cfg(not(feature = "std-groups"))]
fn main() {}
