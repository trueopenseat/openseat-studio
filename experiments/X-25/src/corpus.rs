//! The corpus and the judge of X-25, the same for every library.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SP: &str = "https://hub.example.test/auth/saml/corp/metadata";
pub const ACS: &str = "https://hub.example.test/auth/saml/corp/acs";
pub const REQUEST: &str = "_req-7f3a9c2e5b1d4a68";
/// 2026-12-04T12:00:00Z, the time that the samples are made for.
const NOW: u64 = 1_796_385_600;
/// The checks of SIGN-05 in their order, and the one of its step 4.
const CHECKS: [&str; 12] = [
    "size",
    "dtd",
    "assertion_count",
    "signature",
    "signed_scope",
    "issuer",
    "destination",
    "audience",
    "recipient",
    "time",
    "replay",
    "name_id_format",
];

pub type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

pub fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(NOW)
}

/// One answer, as the browser brings it back to the request `request`.
pub struct Ask<'a> {
    pub metadata: &'a str,
    pub document: &'a [u8],
    pub request: &'a str,
}

/// Why a library refused an answer.
pub struct Refusal {
    pub text: String,
    /// The checks of SIGN-05 that the refusal can stand for. Some errors do
    /// not tell two of them apart.
    pub checks: &'static [&'static str],
}

impl Refusal {
    fn one_line(&self) -> String {
        self.text.replace('\n', " ")
    }
}

/// What the library did with a sample: the values that it read, or the checks
/// that its refusal stands for.
type Did<'a> = Result<&'a str, &'a [&'a str]>;

/// Whether the library did what the manifest says. `signed` is the reading of
/// what the provider signed.
fn judge(expected: &str, signed: &str, did: Did) -> Outcome<bool> {
    let (word, studio) = match expected.strip_prefix("studio:") {
        Some(check) => (check, true),
        None => (expected, false),
    };
    if !CHECKS.contains(&word) && (studio || !["accept", "either"].contains(&word)) {
        return Err(format!("the manifest names no check: {expected}").into());
    }
    let may_accept = studio || word == "accept" || word == "either";
    Ok(match did {
        Ok(read) => may_accept && read == signed,
        Err(at) => word == "either" || at.contains(&word),
    })
}

/// Gives the whole corpus to a library. `fresh` makes a relying party that has
/// seen no answer yet.
pub fn run<L: FnMut(&Ask) -> Result<String, Refusal>>(fresh: impl Fn() -> L) -> Outcome<()> {
    let corpus = Path::new("corpus");
    let hub = std::fs::read_to_string(corpus.join("hub/cases/metadata.xml"))?;
    let (mut samples, mut accepted, mut left) = (0, 0, 0);
    let mut wrong = Vec::new();
    for line in std::fs::read_to_string(corpus.join("manifest.tsv"))?.lines() {
        if line.starts_with('#') {
            continue;
        }
        let [file, expected, signed, _] = line.split('\t').collect::<Vec<_>>()[..] else {
            return Err(format!("the manifest has a line without four parts: {line}").into());
        };
        samples += 1;
        let path = corpus.join(file);
        let own = std::fs::read_to_string(path.with_file_name("metadata.xml"));
        let metadata = own.as_deref().unwrap_or(&hub);
        let document = std::fs::read(path)?;
        let ask = |request| Ask {
            metadata,
            document: &document,
            request,
        };
        let mut library = fresh();
        let read = library(&ask(REQUEST));
        let did = read.as_deref().map_err(|refusal| refusal.checks);
        println!("{file}\n    expected {expected}");
        match &read {
            Ok(read) => println!("    accepted {read}"),
            Err(refusal) => println!(
                "    refused  {} [{}]",
                refusal.one_line(),
                refusal.checks.join("|")
            ),
        }
        let mut right = judge(expected, signed, did)?;
        if read.is_ok() {
            accepted += 1;
            left += usize::from(expected.starts_with("studio:"));
            // An answer works once, and for its own request only.
            for (what, request, library) in [
                ("a second time", REQUEST, &mut library),
                ("for another request", "_req-another", &mut fresh()),
            ] {
                match library(&ask(request)) {
                    Err(refusal) if refusal.checks == ["replay"] => {}
                    Err(refusal) => {
                        println!("    {what}: refused  {}", refusal.one_line());
                        right = false;
                    }
                    Ok(_) => {
                        println!("    {what}: accepted");
                        right = false;
                    }
                }
            }
        }
        if !right {
            wrong.push(file.to_owned());
        }
    }
    println!("\n{samples} samples, {accepted} accepted, {left} of them for a check of the Studio");
    if wrong.is_empty() {
        return Ok(());
    }
    Err(format!("not as the manifest says: {}", wrong.join(" ")).into())
}

#[cfg(test)]
mod tests {
    use super::judge;

    fn right(expected: &str, did: super::Did) -> bool {
        judge(expected, "member", did).unwrap()
    }

    #[test]
    fn a_forged_value_is_never_right() {
        for expected in ["accept", "either", "studio:signed_scope", "signature"] {
            assert!(!right(expected, Ok("admin")), "{expected}");
        }
        assert!(right("accept", Ok("member")) && right("either", Ok("member")));
        assert!(right("studio:signed_scope", Ok("member")));
        assert!(!right("signature", Ok("member")));
    }

    #[test]
    fn a_refusal_counts_at_the_named_check_alone() {
        assert!(right("time", Err(&["time"])) && !right("time", Err(&["size"])));
        assert!(right("signature", Err(&["assertion_count", "signature"])));
        assert!(right("studio:signature", Err(&["signature"])));
        assert!(!right("studio:signature", Err(&["size"])));
        assert!(!right("size", Err(&[])) && !right("accept", Err(&["size"])));
        assert!(right("either", Err(&["destination"])));
    }

    #[test]
    fn a_word_that_is_no_check_ends_the_run() {
        for expected in ["banana", "studio:banana", "studio:accept", ""] {
            assert!(
                judge(expected, "member", Err(&["size"])).is_err(),
                "{expected}"
            );
        }
    }
}
