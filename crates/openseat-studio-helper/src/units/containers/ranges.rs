//! The subordinate ids of a person (CNTR-02). They are judged before any
//! Podman command, which would run with fewer ids and say so late.

use openseat_studio_types::error::{Error, ErrorCode, Fault, Result};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::nss;
use std::time::{Duration, Instant};

/// What an image needs, `nobody` among it.
const LEAST: u64 = 65_536;
const GETSUBIDS: &str = "/usr/bin/getsubids";

/// Ids that follow each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Range {
    pub first: u32,
    pub count: u32,
}

impl Range {
    const fn end(self) -> u64 {
        self.first as u64 + self.count as u64
    }
    pub fn has(self, id: u32) -> bool {
        id >= self.first && u64::from(id) < self.end()
    }
    fn meets(self, other: Self) -> bool {
        u64::from(self.first) < other.end() && u64::from(other.first) < self.end()
    }
}

/// The ranges of one person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ranges {
    pub uids: Vec<Range>,
    pub gids: Vec<Range>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Uid,
    Gid,
}

impl Kind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Uid => "uid",
            Self::Gid => "gid",
        }
    }
    const fn file(self) -> &'static str {
        match self {
            Self::Uid => "/etc/subuid",
            Self::Gid => "/etc/subgid",
        }
    }
}

fn refused(kind: Kind, source: &str, why: String) -> Error {
    Error::of(ErrorCode::IdentitySubidMissing)
        .with_fault(Fault::Operator)
        .with("step", "subordinate ids")
        .with("ids", kind.as_str())
        .with("source", source)
        .with("why", why)
}

/// The source that `/etc/nsswitch.conf` names. No line means the files.
fn source(nsswitch: &str) -> String {
    let line = nsswitch.lines().find_map(|line| {
        let line = line.split('#').next().unwrap_or_default().trim();
        line.strip_prefix("subid:")
    });
    let word = line.and_then(|l| l.split_whitespace().next());
    word.unwrap_or("files").to_owned()
}

/// The source on this host.
pub fn source_here() -> String {
    source(&text_of("/etc/nsswitch.conf"))
}

/// The entries of a file: whose, and what. A line that is none is left out,
/// as the tools of the host do.
fn entries(text: &str) -> impl Iterator<Item = (&str, Range)> {
    text.lines().filter_map(|line| {
        let mut fields = line.trim().split(':');
        let (owner, first, count) = (fields.next()?, fields.next()?, fields.next()?);
        let range = Range {
            first: first.parse().ok()?,
            count: count.parse().ok().filter(|n| *n > 0)?,
        };
        (fields.next().is_none() && !owner.is_empty()).then_some((owner, range))
    })
}

/// The lines of `getsubids`: `0: ana 100000 65536`.
fn listed(text: &str) -> Vec<Range> {
    let ranges = text.lines().filter_map(|line| {
        let mut words = line.split_whitespace().rev();
        let count = words.next()?.parse().ok()?;
        let first = words.next()?.parse().ok()?;
        Some(Range { first, count })
    });
    ranges.filter(|r| r.count > 0).collect()
}

/// Judges the ranges of a person. `others` are the entries of other owners,
/// and `taken` the ids that somebody has already.
fn judge(
    kind: Kind,
    source: &str,
    own: &[Range],
    others: &[(String, Range)],
    taken: &[u32],
) -> Result<()> {
    if own.is_empty() {
        return Err(refused(kind, source, "the account has none".into()));
    }
    let all: u64 = own.iter().map(|r| u64::from(r.count)).sum();
    if all < LEAST {
        return Err(refused(
            kind,
            source,
            format!("the account has {all}, and {LEAST} are needed"),
        ));
    }
    for range in own {
        if let Some((owner, _)) = others.iter().find(|(_, other)| range.meets(*other)) {
            return Err(refused(
                kind,
                source,
                format!("the ids from {} overlap those of {owner}", range.first),
            ));
        }
        if let Some(id) = [0].iter().chain(taken).find(|id| range.has(**id)) {
            return Err(refused(
                kind,
                source,
                format!(
                    "the ids from {} hold the {} {id}",
                    range.first,
                    kind.as_str()
                ),
            ));
        }
    }
    Ok(())
}

/// The third field of each line of `/etc/passwd` or `/etc/group`.
fn ids_of(text: &str) -> Vec<u32> {
    let ids = text
        .lines()
        .filter_map(|l| l.split(':').nth(2)?.parse().ok());
    ids.collect()
}

fn text_of(path: &str) -> String {
    std::fs::read(path).map_or_else(
        |_| String::new(),
        |bytes| String::from_utf8_lossy(&bytes).into_owned(),
    )
}

async fn asked(kind: Kind, who: &str, limit: Instant) -> Vec<Range> {
    let mut command = std::process::Command::new(GETSUBIDS);
    if kind == Kind::Gid {
        command.arg("-g");
    }
    command.arg(who);
    match nss::run_child(command, limit).await {
        Ok(answer) => listed(&String::from_utf8_lossy(&answer)),
        // Without an answer there is no range.
        Err(_) => Vec::new(),
    }
}

/// The ranges of a person, judged. `people` have storage on this host, each
/// with a name, a uid and a gid, and can be unknown to the files of it.
pub async fn of(who: &PosixIdentity, people: &[(String, u32, u32)]) -> Result<Ranges> {
    let source = source_here();
    let limit = Instant::now() + Duration::from_secs(3);
    let mut found = Vec::new();
    for kind in [Kind::Uid, Kind::Gid] {
        let text = text_of(kind.file());
        let is_own = |owner: &str| owner == who.name || owner == who.uid.to_string();
        let (own, others): (Vec<Range>, Vec<(String, Range)>) = if source == "files" {
            let (own, others): (Vec<_>, Vec<_>) =
                entries(&text).partition(|(owner, _)| is_own(owner));
            (
                own.into_iter().map(|(_, range)| range).collect(),
                others.into_iter().map(|(o, r)| (o.to_owned(), r)).collect(),
            )
        } else {
            let mut own = asked(kind, &who.uid.to_string(), limit).await;
            if own.is_empty() {
                own = asked(kind, &who.name, limit).await;
            }
            (own, Vec::new())
        };
        let (accounts, mut taken) = match kind {
            Kind::Uid => ("/etc/passwd", vec![who.uid]),
            Kind::Gid => ("/etc/group", vec![who.gid]),
        };
        taken.extend(ids_of(&text_of(accounts)));
        taken.extend(people.iter().map(|(_, uid, gid)| match kind {
            Kind::Uid => *uid,
            Kind::Gid => *gid,
        }));
        judge(kind, &source, &own, &others, &taken)?;
        found.push(own);
    }
    let gids = found.pop().unwrap_or_default();
    let uids = found.pop().unwrap_or_default();
    Ok(Ranges { uids, gids })
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn range(first: u32, count: u32) -> Range {
        Range { first, count }
    }

    fn why(own: &[Range], others: &[(String, Range)], taken: &[u32]) -> Option<String> {
        let error = judge(Kind::Uid, "files", own, others, taken).err()?;
        assert_eq!(error.code, ErrorCode::IdentitySubidMissing);
        assert_eq!(error.detail["source"], "files");
        Some(error.detail["why"].as_str().unwrap().to_owned())
    }

    /// AT-LNCH-04-2 and AT-LNCH-04-3: the table of CNTR-02, row by row.
    #[test]
    fn at_lnch_04_2_a_range_that_is_missing_small_or_shared_is_refused() {
        let good = [range(100_000, 65_536)];
        assert_eq!(why(&good, &[], &[33, 65_534, 1000]), None);
        assert!(why(&[], &[], &[]).unwrap().contains("none"));
        assert!(
            why(&[range(100_000, 65_535)], &[], &[])
                .unwrap()
                .contains("65535")
        );
        // Several entries count together.
        let halves = [range(100_000, 32_768), range(200_000, 32_768)];
        assert_eq!(why(&halves, &[], &[]), None);
        let other = |first| [("containers".to_owned(), range(first, 65_536))];
        assert!(
            why(&good, &other(165_535), &[])
                .unwrap()
                .contains("containers")
        );
        assert!(
            why(&good, &other(34_465), &[])
                .unwrap()
                .contains("containers")
        );
        assert_eq!(why(&good, &other(165_536), &[]), None);
        assert_eq!(why(&good, &other(34_464), &[]), None);
        assert!(why(&good, &[], &[100_000]).unwrap().contains("100000"));
        assert!(why(&good, &[], &[165_535]).unwrap().contains("165535"));
        assert!(
            why(&[range(0, 65_536)], &[], &[])
                .unwrap()
                .contains("uid 0")
        );
        // The end of the numbers is no overflow.
        assert_eq!(why(&[range(u32::MAX - 65_535, 65_536)], &[], &[]), None);
    }

    #[test]
    fn the_files_are_read_as_the_tools_of_the_host_read_them() {
        let text = "ana:100000:65536\n1000:200000:10\n# x\nben:x:1\nben:1\nben:1:0\nben:5:5:5\n";
        let found: Vec<_> = entries(text).collect();
        assert_eq!(
            found,
            [
                ("ana", range(100_000, 65_536)),
                ("1000", range(200_000, 10))
            ]
        );
        assert_eq!(
            listed("0: ana 100000 65536\n1: ana 300000 1\n"),
            [range(100_000, 65_536), range(300_000, 1)]
        );
        assert_eq!(listed("Error fetching ranges\n"), []);
        assert_eq!(source("passwd: files\n"), "files");
        assert_eq!(source("subid:  sss # x\n"), "sss");
        assert_eq!(source("#subid: sss\n"), "files");
        assert_eq!(
            ids_of("root:x:0:0::/:/bin/sh\nbad\nana:x:1000:1000::/:"),
            [0, 1000]
        );
    }
}
