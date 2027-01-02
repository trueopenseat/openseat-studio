//! `cargo xtask check-deps`: the rules about dependencies that cargo-deny
//! cannot hold. `cargo xtask licences`: see [`licences`].

mod licences;

use std::collections::BTreeSet;
use std::process::{Command, ExitCode};

/// Crates of the server, its backends and the root programs that the client
/// build never holds (STK-07). The chapter also names small crates such as
/// `sha2` and `subtle`; the HTTP client and the types of the Studio need
/// those, so they are not held here.
const NOT_IN_THE_CLIENT: &[&str] = &[
    "argon2",
    "axum",
    "bollard",
    "jsonwebtoken",
    "k8s-openapi",
    "kube",
    "ldap3",
    "libsqlite3-sys",
    "nonstick",
    "opentelemetry",
    "pam-client",
    "pty-process",
    "russh",
    "russh-sftp",
    "saml-rs",
    "sqlx",
    "starlark",
    "uzers",
    "zbus",
];

/// The crates that may come from a git source, all from one revision of the
/// Hub (HUB-06). `openseat-types` is there for the first one alone.
const FROM_THE_HUB: &[&str] = &["openseat-secrets", "openseat-shim", "openseat-types"];
const HUB: &str = "git+https://github.com/trueopenseat/openseat?rev=4689afc401cec0114899cb0c1bb891bb3dc08c6b#4689afc401cec0114899cb0c1bb891bb3dc08c6b";

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("check-deps") => {
            let mut problems = lock_problems(include_str!("../../Cargo.lock"));
            match client_crates() {
                Ok(crates) => problems.extend(client_problems(&crates)),
                Err(error) => problems.push(error),
            }
            for problem in &problems {
                eprintln!("{problem}");
            }
            if problems.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Some("licences") => {
            let arguments: Vec<String> = std::env::args().skip(2).collect();
            match licences::licences(&arguments) {
                Ok(text) => {
                    print!("{text}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("{error}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!("usage: cargo xtask check-deps | licences ARGUMENTS OF CARGO TREE");
            ExitCode::from(2)
        }
    }
}

/// The names of all crates that the client build links.
fn client_crates() -> Result<BTreeSet<String>, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let args =
        "tree --locked -p openseat-studio-cli --no-default-features -e normal --prefix none -f {p}";
    let output = Command::new(cargo)
        .args(args.split(' '))
        .output()
        .map_err(|e| format!("cargo tree: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo tree failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text
        .lines()
        .filter_map(|l| l.split(' ').next())
        .map(str::to_owned)
        .collect())
}

fn client_problems(crates: &BTreeSet<String>) -> Vec<String> {
    if !crates.contains("reqwest") {
        return vec!["the list of the client's crates cannot be right: it has no reqwest".into()];
    }
    let bad = NOT_IN_THE_CLIENT.iter().filter(|c| crates.contains(**c));
    bad.map(|c| format!("the client build links {c}, which belongs to the server"))
        .collect()
}

fn lock_problems(lock: &str) -> Vec<String> {
    let Ok(lock) = lock.parse::<toml::Table>() else {
        return vec!["Cargo.lock cannot be read".into()];
    };
    let packages = lock
        .get("package")
        .and_then(|p| p.as_array())
        .cloned()
        .unwrap_or_default();
    let mut problems = Vec::new();
    let mut sqlite = Vec::new();
    for package in &packages {
        let text = |key: &str| {
            package
                .get(key)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
        };
        let (name, source) = (text("name"), text("source"));
        if name == "libsqlite3-sys" {
            sqlite.push(text("version").to_owned());
        }
        if source.starts_with("git+") && !(source == HUB && FROM_THE_HUB.contains(&name)) {
            problems.push(format!("{name} comes from {source}, which is not allowed"));
        }
        if [
            "openseat-hub",
            "openseat-registry",
            "openseat-cli",
            "openseat-store",
            "openseat-auth",
        ]
        .iter()
        .any(|p| name.starts_with(p))
        {
            problems.push(format!("{name} is a crate of another product"));
        }
    }
    // An older line of the binding holds a SQLite with RUSTSEC-2026-0459.
    // 0.38 is the first one that sqlx 0.9 takes.
    let minor = |v: &String| v.split('.').nth(1).and_then(|m| m.parse::<u32>().ok());
    if sqlite.len() != 1 || !sqlite.iter().all(|v| minor(v) >= Some(38)) {
        problems.push(format!(
            "the lock file holds these versions of libsqlite3-sys: {sqlite:?}"
        ));
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_file_holds_one_sqlite_and_only_leaf_crates_of_the_hub() {
        assert_eq!(
            lock_problems(include_str!("../../Cargo.lock")),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_wrong_lock_file_is_seen() {
        let lock = |name: &str, version: &str, source: &str| {
            format!(
                "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"{source}\"\n"
            )
        };
        let sqlite = lock("libsqlite3-sys", "0.38.1", "registry");
        assert!(lock_problems(&sqlite).is_empty());
        for more in [
            lock("libsqlite3-sys", "0.30.1", "registry"),
            lock("openseat-store", "0.1.0", HUB),
            lock("other", "0.1.0", HUB),
            lock(
                "openseat-shim",
                "0.1.0",
                "git+https://github.com/trueopenseat/openseat?branch=main#1",
            ),
        ] {
            assert_eq!(
                lock_problems(&format!("{sqlite}{more}")).len().min(1),
                1,
                "{more}"
            );
        }
        assert_eq!(
            client_problems(&["reqwest", "sqlx"].map(String::from).into()).len(),
            1
        );
    }
}
