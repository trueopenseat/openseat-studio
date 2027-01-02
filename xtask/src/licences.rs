//! `cargo xtask licences ARGUMENTS`: the licences of everything that Cargo
//! links into a program, for the image that holds it. The arguments say which
//! program, as `cargo tree` takes them.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

/// How the file of a licence begins, in capitals.
const FILES: [&str; 5] = ["LICEN", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE"];

/// For a crate that says "MIT" and brings no text.
const MIT: &str = include_str!("mit.txt");

/// A crate that is linked.
struct Linked {
    name: String,
    licence: String,
    authors: String,
    /// What its files say.
    texts: Vec<String>,
}

/// The whole text.
pub fn licences(arguments: &[String]) -> Result<String, String> {
    let mut tree = vec!["tree", "--locked", "--prefix", "none", "--format", "{p}"];
    // A macro and a build script run at the build and are not in the program.
    tree.extend(["--edges", "normal,no-proc-macro"]);
    tree.extend(arguments.iter().map(String::as_str));
    let mut linked = names(&cargo(&tree)?);
    // Without the platform Cargo would bring the crates of every other one.
    let platform = match arguments.iter().position(|a| a == "--target") {
        Some(at) => arguments.get(at + 1).cloned().unwrap_or_default(),
        None => host()?,
    };
    let mut metadata = vec!["metadata", "--locked", "--format-version", "1"];
    metadata.extend(["--filter-platform", &platform]);
    let all = cargo(&metadata)?;
    let all: Value = serde_json::from_str(&all).map_err(|e| format!("cargo metadata: {e}"))?;
    let all = all["packages"].as_array().cloned().unwrap_or_default();
    let mut crates = Vec::new();
    for package in &all {
        let text = |key: &str| package[key].as_str().unwrap_or_default().to_owned();
        let name = format!("{} {}", text("name"), text("version"));
        // The crates of this repository are under its own licence.
        if !linked.remove(&name) || package["source"].is_null() {
            continue;
        }
        let directory = text("manifest_path");
        let directory = Path::new(&directory).parent().unwrap_or(Path::new("/"));
        let authors = package["authors"].as_array().into_iter().flatten();
        let authors: Vec<&str> = authors.filter_map(Value::as_str).collect();
        crates.push(Linked {
            texts: texts(directory).map_err(|e| format!("{name}: {e}"))?,
            licence: text("license"),
            authors: authors.join(", "),
            name,
        });
    }
    if crates.is_empty() || !linked.is_empty() {
        return Err(format!("no licence was looked for: {linked:?}"));
    }
    written(&crates)
}

/// The platform of this machine, as Cargo names it.
fn host() -> Result<String, String> {
    let output = Command::new("rustc").arg("-vV").output();
    let output = output.map_err(|e| format!("rustc: {e}"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let host = text.lines().find_map(|l| l.strip_prefix("host: "));
    host.map(str::to_owned)
        .ok_or_else(|| "rustc does not name its host".into())
}

fn cargo(arguments: &[&str]) -> Result<String, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let output = Command::new(cargo)
        .args(arguments)
        .output()
        .map_err(|e| format!("cargo {}: {e}", arguments[0]))?;
    if !output.status.success() {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(format!("cargo {} failed: {why}", arguments[0]));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// `ring v0.17.8 (*)` is `ring 0.17.8`.
fn names(tree: &str) -> BTreeSet<String> {
    tree.lines()
        .filter_map(|line| {
            let mut words = line.split(' ');
            let (name, version) = (words.next()?, words.next()?);
            Some(format!("{name} {}", version.strip_prefix('v')?))
        })
        .collect()
}

/// The texts of a crate, from the files at its top.
fn texts(directory: &Path) -> std::io::Result<Vec<String>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let name = name.to_uppercase();
        if !FILES.iter().any(|f| name.starts_with(f)) {
            continue;
        }
        if path.is_dir() {
            for inner in std::fs::read_dir(&path)? {
                files.push(inner?.path());
            }
        } else {
            files.push(path);
        }
    }
    files.sort();
    let mut texts = Vec::new();
    for file in files.iter().filter(|f| f.is_file()) {
        let text = std::fs::read(file)?;
        texts.push(String::from_utf8_lossy(&text).trim().to_owned());
    }
    texts.retain(|t| !t.is_empty());
    Ok(texts)
}

/// The list of the crates, then each text once with the crates that have it.
fn written(crates: &[Linked]) -> Result<String, String> {
    let mut list = String::new();
    let mut by_text: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for one in crates {
        list.push_str(&format!("{}: {}\n", one.name, one.licence));
        let mut texts = one.texts.clone();
        if texts.is_empty() {
            texts.push(without_a_file(one)?);
        }
        for text in texts {
            by_text.entry(text).or_default().push(&one.name);
        }
    }
    let mut out = format!("This program is linked with these crates of Rust:\n\n{list}");
    for (text, names) in by_text {
        let line = "-".repeat(72);
        out.push_str(&format!("\n{line}\n{}:\n\n{text}\n", names.join(", ")));
    }
    Ok(out)
}

/// What stands for a crate that names its licence and brings no text of it.
fn without_a_file(one: &Linked) -> Result<String, String> {
    let words: Vec<&str> = one.licence.split([' ', '/', '(', ')']).collect();
    if words.contains(&"Apache-2.0") && !words.contains(&"AND") {
        return Ok(
            "Under the Apache License, Version 2.0: the file LICENSE beside this one.".into(),
        );
    }
    if one.licence == "MIT" {
        let authors = match one.authors.as_str() {
            "" => format!("the authors of {}", one.name),
            authors => authors.to_owned(),
        };
        return Ok(format!("Copyright (c) {authors}\n\n{}", MIT.trim()));
    }
    Err(format!(
        "{} has no file with its licence, {}: say here what stands for it",
        one.name, one.licence
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linked(name: &str, licence: &str, texts: &[&str]) -> Linked {
        Linked {
            name: name.into(),
            licence: licence.into(),
            authors: String::new(),
            texts: texts.iter().map(|t| (*t).to_owned()).collect(),
        }
    }

    #[test]
    fn the_tree_gives_each_crate_once() {
        let tree = "ring v0.17.8\nours v0.1.0 (/somewhere)\nring v0.17.8 (*)\n\n";
        let expected = ["ours 0.1.0", "ring 0.17.8"].map(str::to_owned);
        assert_eq!(names(tree), BTreeSet::from(expected));
    }

    #[test]
    fn a_text_stands_once_with_all_that_have_it() {
        let crates = [
            linked("a 1.0.0", "MIT", &["the same"]),
            linked("b 1.0.0", "MIT OR Apache-2.0", &["the same", "another"]),
        ];
        let text = written(&crates).unwrap();
        assert!(text.contains("b 1.0.0: MIT OR Apache-2.0\n"));
        assert!(text.contains("a 1.0.0, b 1.0.0:\n\nthe same\n"));
        assert!(text.contains("\nb 1.0.0:\n\nanother\n"));
        assert_eq!(text.matches("the same").count(), 1);
    }

    #[test]
    fn a_crate_without_a_file_gets_the_text_of_what_it_names() {
        let text = |licence| written(&[linked("a 1.0.0", licence, &[])]);
        assert!(text("MIT/Apache-2.0").unwrap().contains("file LICENSE"));
        let mit = text("MIT").unwrap();
        assert!(mit.contains("the authors of a 1.0.0"));
        assert!(mit.contains("Permission is hereby granted"));
        // Nobody has looked at these, so the build of the image stops.
        for licence in ["", "ISC", "Apache-2.0 AND ISC"] {
            assert!(text(licence).unwrap_err().contains("a 1.0.0"), "{licence}");
        }
    }

    #[test]
    fn the_agent_names_its_cryptography() {
        let text = licences(&["-p".into(), "openseat-studio-agent".into()]).unwrap();
        assert!(text.contains("\nring 0."));
        assert!(!text.contains("\nopenseat-studio-types "));
        // It makes code for the others and is in no program.
        assert!(!text.contains("\nserde_derive "));
    }
}
