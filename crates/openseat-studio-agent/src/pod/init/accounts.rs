//! The files `passwd` and `group` of a session: those of the image, in which
//! the person has the one entry for the own name and the own numbers
//! (KUBE-03). Everything here is text; nothing is read or written.

use std::path::Path;

/// Who the session is.
pub(super) struct Account<'a> {
    pub(super) name: &'a str,
    pub(super) uid: u32,
    pub(super) gid: u32,
    /// The supplementary groups, without the gid.
    pub(super) groups: &'a [u32],
    pub(super) home: &'a Path,
    pub(super) shell: &'a str,
}

/// The lines of a file of the image. They may be no UTF-8, and an image can
/// hold anything, so they stay bytes.
fn lines(image: &[u8]) -> impl Iterator<Item = &[u8]> {
    image.split(|b| *b == b'\n').filter(|l| !l.is_empty())
}

fn field(line: &[u8], at: usize) -> &[u8] {
    line.split(|b| *b == b':').nth(at).unwrap_or_default()
}

/// The number in the third field, as a C library reads it: `007` is 7.
fn number(line: &[u8]) -> Option<u32> {
    std::str::from_utf8(field(line, 2))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// The file `passwd`. An entry of the image with the name or the uid of the
/// person goes, so that every lookup has one answer.
pub(super) fn passwd(image: &[u8], who: &Account<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    for line in lines(image) {
        if field(line, 0) != who.name.as_bytes() && number(line) != Some(who.uid) {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
    }
    let Account { name, uid, gid, .. } = who;
    let (home, shell) = (who.home.display(), who.shell);
    // The name stands in the field for the full name too: `git` takes the
    // name of an author from there, and the Studio passes on no other.
    out.extend(format!("{name}:x:{uid}:{gid}:{name}:{home}:{shell}\n").into_bytes());
    out
}

/// The file `group`. The person is a member of exactly the groups that the
/// process has, whatever the image says, so that `id` and `id <name>` agree.
pub(super) fn group(image: &[u8], who: &Account<'_>) -> Vec<u8> {
    let name = who.name.as_bytes();
    let is_own = |line: &[u8]| field(line, 0) == name || number(line) == Some(who.gid);
    let kept: Vec<&[u8]> = lines(image).filter(|l| !is_own(l)).collect();
    let has_name = |gid: u32| kept.iter().any(|l| number(l) == Some(gid));
    let groups = who.groups.iter().copied();
    let unnamed: Vec<u32> = groups.filter(|g| !has_name(*g)).collect();
    let made: Vec<String> = unnamed.iter().map(|g| format!("g{g}")).collect();

    let mut out = Vec::new();
    for line in kept {
        if made.iter().any(|m| m.as_bytes() == field(line, 0)) {
            continue;
        }
        let is_member = number(line).is_some_and(|g| who.groups.contains(&g));
        out.extend(with_member(line, name, is_member));
        out.push(b'\n');
    }
    for (group, gid) in made.iter().zip(unnamed) {
        out.extend(format!("{group}:x:{gid}:{}\n", who.name).into_bytes());
    }
    out.extend(format!("{}:x:{}:\n", who.name, who.gid).into_bytes());
    out
}

/// The line of a group with the person in its list, or without.
fn with_member(line: &[u8], name: &[u8], is_member: bool) -> Vec<u8> {
    let listed = field(line, 3).split(|b| *b == b',').any(|m| m == name);
    if listed == is_member {
        return line.to_vec();
    }
    let mut members: Vec<&[u8]> = field(line, 3)
        .split(|b| *b == b',')
        .filter(|m| !m.is_empty() && *m != name)
        .collect();
    if is_member {
        members.push(name);
    }
    let front = [field(line, 0), field(line, 1), field(line, 2)].join(&b':');
    [front, members.join(&b',')].join(&b':')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ada(groups: &[u32]) -> Account<'_> {
        Account {
            name: "ada",
            uid: 2_100_000_001,
            gid: 2_100_000_001,
            groups,
            home: Path::new("/home/openseat-studio/home"),
            shell: "/bin/bash",
        }
    }

    fn text(bytes: Vec<u8>) -> String {
        String::from_utf8(bytes).unwrap()
    }

    const OWN: &str = "ada:x:2100000001:2100000001:ada:/home/openseat-studio/home:/bin/bash\n";

    /// AT-LNCH-05-3: the entries of the image stay, and the person has one.
    #[test]
    fn the_person_is_added_to_the_users_of_the_image() {
        let image = "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534::/:/bin/false";
        let made = text(passwd(image.as_bytes(), &ada(&[])));
        assert_eq!(made, format!("{image}\n{OWN}"));
        assert_eq!(text(passwd(b"", &ada(&[]))), OWN);
    }

    #[test]
    fn an_entry_with_the_name_or_the_uid_is_replaced() {
        let image = "ada:x:5:5::/:/bin/sh\n\
                     old:x:2100000001:7::/:/bin/sh\n\
                     odd:x: 02100000001:7::/:/bin/sh\n\
                     adam:x:6:6::/:/bin/sh\n";
        let made = text(passwd(image.as_bytes(), &ada(&[])));
        assert_eq!(made, format!("adam:x:6:6::/:/bin/sh\n{OWN}"));
    }

    #[test]
    fn what_is_no_entry_stays_as_it_is() {
        let image = b"# a note\n\n+::::::\n\xff\xfe:x:9:9::/:\n";
        let made = passwd(image, &ada(&[]));
        assert!(made.starts_with(b"# a note\n+::::::\n\xff\xfe:x:9:9::/:\nada:"));
        assert!(group(b"# a note\nx\n", &ada(&[])).starts_with(b"# a note\nx\nada:"));
    }

    #[test]
    fn a_group_without_a_name_gets_one() {
        let image = "root:x:0:\nvideo:x:44:bob\n";
        let made = text(group(image.as_bytes(), &ada(&[44, 30001])));
        let own = "g30001:x:30001:ada\nada:x:2100000001:\n";
        assert_eq!(made, format!("root:x:0:\nvideo:x:44:bob,ada\n{own}"));
    }

    /// AT-LNCH-05-5: what the image says about the person counts for nothing.
    #[test]
    fn the_image_makes_the_person_a_member_of_nothing() {
        let image = "docker:x:999:ada\nsudo:x:27:bob,ada,eve\nadamant:x:28:adam\n\
                     ada:x:50:\nother:x:2100000001:eve\n";
        let made = text(group(image.as_bytes(), &ada(&[])));
        let left = "docker:x:999:\nsudo:x:27:bob,eve\nadamant:x:28:adam\n";
        assert_eq!(made, format!("{left}ada:x:2100000001:\n"));
    }

    #[test]
    fn a_made_name_belongs_to_one_group() {
        let made = text(group(b"g7:x:8:\ng9:x:9:\n", &ada(&[7, 9])));
        assert_eq!(made, "g9:x:9:ada\ng7:x:7:ada\nada:x:2100000001:\n");
    }
}
