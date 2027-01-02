//! The Dockerfile of a repository, read and written anew (BULD-05).
//!
//! The builder gets the file that [`Dockerfile::write`] makes and never that
//! of the repository. So where this parser and the builder would read a text in
//! two ways, the reading here is the one that counts.

use super::{Source, image_name, refusal};
use crate::error::{Error, ErrorCode, Result};
use std::collections::BTreeMap;

/// The most bytes of a Dockerfile.
pub const LARGEST: usize = 256 << 10;
/// The most stages, and the most images that `COPY --from` names besides.
/// The resolver asks a registry for each image.
const MOST_IMAGES: usize = 64;

/// A part of a line that is written.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Piece {
    /// As it is.
    Text(String),
    /// An image, whose digest is put in.
    Image(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Stage {
    /// Its name in lower case.
    name: Option<String>,
    /// Its image, an earlier stage by its place, or neither for `scratch`.
    base: Base,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Base {
    Scratch,
    Stage(usize),
    Image(String),
}

/// A Dockerfile that has only what is allowed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dockerfile {
    escape: char,
    lines: Vec<Vec<Piece>>,
    stages: Vec<Stage>,
    /// What was left out, with the line of each.
    pub warnings: Vec<(usize, String)>,
}

fn error(code: ErrorCode, line: usize, text: impl Into<String>) -> Error {
    refusal(code, "build.dockerfile", &Source::File, text).with("line", line)
}

fn forbidden(line: usize, text: impl Into<String>) -> Error {
    error(ErrorCode::EnvironmentForbiddenProperty, line, text)
}

fn invalid(line: usize, text: impl Into<String>) -> Error {
    error(ErrorCode::EnvironmentConfigInvalid, line, text)
}

/// The lines with their numbers, those that go on in the next one joined, and
/// without comments.
fn logical_lines(text: &str, escape: char) -> Result<Vec<(usize, String)>> {
    let mut lines: Vec<(usize, String)> = Vec::new();
    let mut goes_on = false;
    for (at, line) in text.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let number = at + 1;
        if line.chars().any(|c| c.is_control() && c != '\t') {
            return Err(invalid(number, "The line has a control character."));
        }
        // Comments and empty lines do not end a line that goes on.
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let end = line.trim_end_matches([' ', '\t']);
        let (part, more) = match end.strip_suffix(escape) {
            // Two of them stand for one, says the newer reading. The older one
            // takes the next line in. Nobody has to guess.
            Some(rest) if rest.ends_with(escape) => {
                return Err(invalid(number, "The line ends with two escape characters."));
            }
            Some(rest) => (rest, true),
            None => (line, false),
        };
        match lines.last_mut() {
            Some((_, last)) if goes_on => last.push_str(part),
            _ => lines.push((number, part.trim_start().to_owned())),
        }
        goes_on = more;
    }
    for (number, line) in &mut lines {
        line.truncate(line.trim_end().len());
        if line.ends_with(escape) {
            return Err(invalid(*number, "The line ends with an escape character."));
        }
    }
    lines.retain(|(_, line)| !line.is_empty());
    Ok(lines)
}

/// The character of the directive `escape`, which stands before all else.
fn escape_character(text: &str) -> Result<char> {
    let mut seen = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let directive = line
            .trim()
            .strip_prefix('#')
            .and_then(|l| l.split_once('='));
        let Some((name, value)) = directive else {
            break;
        };
        let name = name.trim().to_ascii_lowercase();
        let is_word = |n: &str| {
            n.starts_with(|c: char| c.is_ascii_alphabetic())
                && n.bytes().all(|b| b.is_ascii_alphanumeric())
        };
        if !is_word(&name) || value.trim().is_empty() {
            break;
        }
        if name == "escape" {
            match value.trim() {
                "\\" => seen.push('\\'),
                "`" => seen.push('`'),
                _ => {
                    return Err(invalid(
                        at + 1,
                        "The escape character is `\\` or a backtick.",
                    ));
                }
            }
        }
    }
    match seen[..] {
        [] => Ok('\\'),
        [one] => Ok(one),
        _ => Err(invalid(1, "The directive `escape` stands there twice.")),
    }
}

/// Whether a here-document can begin in the text. It is said of some texts
/// too in which it stands between quotes.
fn has_here_document(text: &str, escape: char) -> bool {
    text.match_indices("<<").any(|(at, _)| {
        let (before, after) = (&text[..at], &text[at + 2..]);
        let quotes = |c: char| c.is_ascii_digit() || c == escape || c == '"' || c == '\'';
        let before = before.trim_end_matches(quotes);
        !after.starts_with('<') && (before.is_empty() || before.ends_with(char::is_whitespace))
    })
}

/// Takes the next word, which is one that starts with `--`.
fn take_option<'a>(rest: &mut &'a str) -> Option<&'a str> {
    if !rest.starts_with("--") {
        return None;
    }
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let (word, after) = rest.split_at(end);
    *rest = after.trim_start();
    Some(word)
}

/// Puts the values of the arguments into a word. `None` where one has no
/// value, or where the word is one that this does not read.
fn expand(word: &str, args: &BTreeMap<String, String>, escape: char) -> Option<String> {
    let mut out = String::new();
    let mut rest = word;
    let mut quote = None;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '"' | '\'' if quote == Some(c) => quote = None,
            '"' | '\'' if quote.is_none() => quote = Some(c),
            c if c == escape && quote != Some('\'') => {
                let next = rest.chars().next()?;
                rest = &rest[next.len_utf8()..];
                out.push(next);
            }
            '$' if quote != Some('\'') => {
                let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
                let braced = rest.strip_prefix('{');
                let from = braced.unwrap_or(rest);
                let end = from.find(|c| !is_name(c)).unwrap_or(from.len());
                let (name, after) = from.split_at(end);
                let value = args.get(name);
                let filled = value.filter(|v| !v.is_empty());
                if braced.is_none() {
                    out.push_str(value?);
                    rest = after;
                } else if let Some(after) = after.strip_prefix('}') {
                    out.push_str(value?);
                    rest = after;
                } else {
                    // `${name:-other}` and `${name:+other}`, with a plain other.
                    let (other, after) = after.split_once('}')?;
                    if other.contains(['$', '"', '\'', escape]) {
                        return None;
                    }
                    match (other.strip_prefix(":-"), other.strip_prefix(":+")) {
                        (Some(other), _) => out.push_str(filled.map_or(other, String::as_str)),
                        (_, Some(other)) => out.push_str(filled.map_or("", |_| other)),
                        _ => return None,
                    }
                    rest = after;
                }
            }
            c => out.push(c),
        }
    }
    quote.is_none().then_some(out)
}

/// Whether a source of `ADD` is an address that is not fetched with HTTP.
fn is_other_address(source: &str) -> bool {
    let source = source
        .trim_matches(['[', '"', ',', '\''])
        .to_ascii_lowercase();
    let scheme = source.split_once("://").map(|(scheme, _)| scheme);
    let path = source.split(['#', '?']).next().unwrap_or_default();
    let is_web = matches!(scheme, Some("http" | "https"));
    scheme.is_some() && !is_web
        || source.starts_with("git@")
        || source.starts_with("github.com/")
        || is_web && path.trim_end_matches('/').ends_with(".git")
}

/// A cache for a `RUN` step, which nothing outside the build fills.
fn is_plain_cache(option: &str) -> bool {
    let Some(mount) = option.strip_prefix("--mount=") else {
        return false;
    };
    let known = [
        "type",
        "target",
        "dst",
        "destination",
        "id",
        "sharing",
        "ro",
        "readonly",
        "rw",
        "readwrite",
        "uid",
        "gid",
        "mode",
    ];
    let mut types = 0;
    let fine = mount.split(',').all(|member| {
        let (name, value) = member.split_once('=').unwrap_or((member, ""));
        types += usize::from(name == "type");
        known.contains(&name) && (name != "type" || value == "cache")
    });
    fine && types == 1
}

struct Reader<'a> {
    file: Dockerfile,
    /// The arguments before the first `FROM`, with the values that hold.
    args: BTreeMap<String, String>,
    given: &'a BTreeMap<String, String>,
    platform: &'a str,
    others: usize,
}

/// Reads a Dockerfile. `args` are the build arguments of the configuration,
/// and `platform` is that of the host, such as `linux/amd64`.
pub fn read(text: &[u8], args: &BTreeMap<String, String>, platform: &str) -> Result<Dockerfile> {
    if text.len() > LARGEST {
        return Err(invalid(1, "The Dockerfile is larger than 256 KiB."));
    }
    let text =
        std::str::from_utf8(text).map_err(|_| invalid(1, "The Dockerfile is no text in UTF-8."))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let escape = escape_character(text)?;
    let (os, architecture) = platform.split_once('/').unwrap_or((platform, ""));
    let mut known = BTreeMap::new();
    for side in ["BUILD", "TARGET"] {
        for (name, value) in [("PLATFORM", platform), ("OS", os), ("ARCH", architecture)] {
            known.insert(format!("{side}{name}"), value.to_owned());
        }
    }
    let mut reader = Reader {
        file: Dockerfile {
            escape,
            lines: Vec::new(),
            stages: Vec::new(),
            warnings: Vec::new(),
        },
        args: known,
        given: args,
        platform,
        others: 0,
    };
    for (number, line) in logical_lines(text, escape)? {
        let end = line.find(char::is_whitespace).unwrap_or(line.len());
        let (instruction, rest) = line.split_at(end);
        reader.line(number, &instruction.to_ascii_uppercase(), rest.trim())?;
    }
    if reader.file.stages.is_empty() {
        return Err(invalid(1, "The Dockerfile has no `FROM`."));
    }
    Ok(reader.file)
}

impl Reader<'_> {
    fn line(&mut self, number: usize, instruction: &str, rest: &str) -> Result<()> {
        if self.file.stages.is_empty() && !matches!(instruction, "FROM" | "ARG") {
            return Err(invalid(
                number,
                "Only `ARG` can stand before the first `FROM`.",
            ));
        }
        if rest.is_empty() {
            return Err(invalid(number, "The instruction has nothing after it."));
        }
        let pieces = match instruction {
            "FROM" => self.from(number, rest)?,
            "RUN" => vec![Piece::Text(self.run(number, rest)?)],
            "COPY" | "ADD" => self.copy(number, instruction, rest)?,
            "ARG" => {
                if self.file.stages.is_empty() {
                    self.global_arg(number, rest)?;
                }
                vec![Piece::Text(rest.to_owned())]
            }
            "ENV" | "LABEL" | "WORKDIR" | "USER" | "SHELL" | "ENTRYPOINT" | "CMD" | "EXPOSE"
            | "VOLUME" | "STOPSIGNAL" | "HEALTHCHECK" | "MAINTAINER" => {
                vec![Piece::Text(rest.to_owned())]
            }
            "ONBUILD" => {
                return Err(forbidden(
                    number,
                    "`ONBUILD` is not accepted. Write the instruction where it is to run.",
                ));
            }
            _ => {
                return Err(forbidden(
                    number,
                    "The instruction is not one that is accepted.",
                ));
            }
        };
        let mut line = vec![Piece::Text(format!("{instruction} "))];
        line.extend(pieces);
        self.file.lines.push(line);
        Ok(())
    }

    fn global_arg(&mut self, number: usize, rest: &str) -> Result<()> {
        // One for each word. A value with a space in it is not read here, and
        // is then missing where a `FROM` needs it.
        for word in rest.split_whitespace() {
            let (name, default) = word
                .split_once('=')
                .map_or((word, None), |(n, d)| (n, Some(d)));
            if !crate::names::is_variable(name) {
                return Err(invalid(number, "The argument has no valid name."));
            }
            let given = self.given.get(name).cloned();
            let default = default.and_then(|d| expand(d, &self.args, self.file.escape));
            match given.or(default) {
                Some(value) => drop(self.args.insert(name.to_owned(), value)),
                None => drop(self.args.remove(name)),
            }
        }
        Ok(())
    }

    fn image(&mut self, number: usize, name: &str) -> Result<String> {
        image_name(name).ok_or_else(|| invalid(number, "The name of the image cannot be read."))
    }

    fn from(&mut self, number: usize, mut rest: &str) -> Result<Vec<Piece>> {
        while let Some(option) = take_option(&mut rest) {
            let platform = option.strip_prefix("--platform=");
            let platform = platform.and_then(|p| expand(p, &self.args, self.file.escape));
            if platform.as_deref() != Some(self.platform) {
                return Err(forbidden(
                    number,
                    format!(
                        "The only option of `FROM` is `--platform={}`.",
                        self.platform
                    ),
                ));
            }
        }
        let words: Vec<_> = rest.split_whitespace().collect();
        let (image, name) = match words[..] {
            [image] => (image, None),
            [image, word, name] if word.eq_ignore_ascii_case("as") => {
                (image, Some(name.to_ascii_lowercase()))
            }
            _ => {
                return Err(invalid(
                    number,
                    "The form is `FROM image` or `FROM image AS name`.",
                ));
            }
        };
        let is_name = |n: &String| {
            n.starts_with(|c: char| c.is_ascii_lowercase())
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        if name.as_ref().is_some_and(|n| !is_name(n) || n == "scratch") {
            return Err(invalid(number, "The stage has no valid name."));
        }
        if name.is_some() && self.file.stages.iter().any(|s| s.name == name) {
            return Err(invalid(number, "Two stages have the same name."));
        }
        let image = expand(image, &self.args, self.file.escape)
            .filter(|i| !i.is_empty())
            .ok_or_else(|| {
                invalid(
                    number,
                    "The image is named by an argument that has no value.",
                )
            })?;
        let base = match self.file.stage(&image, false) {
            Some(place) => Base::Stage(place),
            None if image == "scratch" => Base::Scratch,
            None => Base::Image(self.image(number, &image)?),
        };
        if self.file.stages.len() == MOST_IMAGES {
            return Err(invalid(number, "The Dockerfile has too many stages."));
        }
        let mut pieces = vec![match &base {
            Base::Image(image) => Piece::Image(image.clone()),
            _ => Piece::Text(image.to_ascii_lowercase()),
        }];
        if let Some(name) = &name {
            pieces.push(Piece::Text(format!(" AS {name}")));
        }
        self.file.stages.push(Stage { name, base });
        Ok(pieces)
    }

    fn run(&mut self, number: usize, mut rest: &str) -> Result<String> {
        while let Some(option) = take_option(&mut rest) {
            if !is_plain_cache(option) {
                return Err(forbidden(
                    number,
                    "The only option of `RUN` is `--mount=type=cache` without a source. Use `COPY` to bring files in.",
                ));
            }
            let text = "The cache of a `RUN` is left out. It only makes a build faster.";
            self.file.warnings.push((number, text.to_owned()));
        }
        if rest.is_empty() {
            return Err(invalid(number, "The instruction has no command."));
        }
        self.no_here_document(number, rest)?;
        Ok(rest.to_owned())
    }

    fn no_here_document(&self, number: usize, rest: &str) -> Result<()> {
        if has_here_document(rest, self.file.escape) {
            return Err(forbidden(
                number,
                "A here-document is not accepted. Put the text in a file, and use `COPY`.",
            ));
        }
        Ok(())
    }

    fn copy(&mut self, number: usize, instruction: &str, mut rest: &str) -> Result<Vec<Piece>> {
        let mut pieces = Vec::new();
        while let Some(option) = take_option(&mut rest) {
            let (name, value) = option.split_once('=').unwrap_or((option, ""));
            if value.contains(['"', '\'', self.file.escape]) {
                return Err(forbidden(
                    number,
                    "The value of an option has a quote or an escape in it.",
                ));
            }
            match name {
                "--chown" | "--chmod" if !value.is_empty() => {
                    pieces.push(Piece::Text(format!("{name}={value} ")));
                }
                "--from" if instruction == "COPY" => {
                    if value.is_empty() || value.contains('$') {
                        return Err(invalid(
                            number,
                            "`COPY --from` names a stage or an image, and no variable.",
                        ));
                    }
                    pieces.push(Piece::Text("--from=".into()));
                    pieces.push(match self.file.stage(value, true) {
                        Some(_) => Piece::Text(value.to_ascii_lowercase()),
                        None => {
                            self.others += 1;
                            if self.others > MOST_IMAGES {
                                return Err(invalid(
                                    number,
                                    "The Dockerfile names too many images.",
                                ));
                            }
                            Piece::Image(self.image(number, value)?)
                        }
                    });
                    pieces.push(Piece::Text(" ".into()));
                }
                _ => {
                    return Err(forbidden(
                        number,
                        format!("The option `{name}` of `{instruction}` is not accepted."),
                    ));
                }
            }
        }
        self.no_here_document(number, rest)?;
        if rest.split_whitespace().count() < 2 {
            return Err(invalid(
                number,
                "The instruction needs a source and a target.",
            ));
        }
        if instruction == "ADD" && rest.split([' ', '\t', ',']).any(is_other_address) {
            return Err(forbidden(
                number,
                "`ADD` takes files and addresses with `http` or `https`, and no Git repository.",
            ));
        }
        pieces.push(Piece::Text(rest.to_owned()));
        Ok(pieces)
    }
}

impl Dockerfile {
    /// An earlier stage by its name, and by its number where that counts.
    fn stage(&self, name: &str, numbers: bool) -> Option<usize> {
        let number = name.parse::<usize>().ok().filter(|_| numbers);
        let number = number.filter(|n| *n < self.stages.len() && n.to_string() == name);
        let name = Some(name.to_ascii_lowercase());
        let by_name = self.stages.iter().position(|s| s.name == name);
        by_name.or(number)
    }

    /// Every image of another place, each once, with its registry.
    #[must_use]
    pub fn images(&self) -> Vec<&str> {
        let mut images: Vec<&str> = Vec::new();
        for piece in self.lines.iter().flatten() {
            if let Piece::Image(image) = piece
                && !images.contains(&image.as_str())
            {
                images.push(image);
            }
        }
        images
    }

    /// The image under the stage that is built, whose label is merged and
    /// whose user is kept. `None` where that is `scratch`.
    pub fn base(&self, target: Option<&str>) -> Result<Option<&str>> {
        let last = self.stages.len() - 1;
        let mut place = match target {
            None => last,
            Some(target) => self.stage(target, true).ok_or_else(|| {
                let text = "The Dockerfile has no stage with the name of the target.";
                refusal(
                    ErrorCode::EnvironmentConfigInvalid,
                    "build.target",
                    &Source::File,
                    text,
                )
            })?,
        };
        loop {
            match &self.stages[place].base {
                Base::Scratch => return Ok(None),
                Base::Image(image) => return Ok(Some(image)),
                // It is always an earlier one.
                Base::Stage(earlier) => place = *earlier,
            }
        }
    }

    /// The file for the builder. `digests` has one for each of
    /// [`Self::images`].
    pub fn write(&self, digests: &BTreeMap<String, String>) -> Result<String> {
        let mut out = String::new();
        if self.escape != '\\' {
            out.push_str(&format!("# escape={}\n", self.escape));
        }
        for piece in self.lines.iter().flat_map(|line| {
            let end = Piece::Text("\n".into());
            line.iter().cloned().chain([end])
        }) {
            match piece {
                Piece::Text(text) => out.push_str(&text),
                Piece::Image(image) => out.push_str(&pinned(&image, digests)?),
            }
        }
        Ok(out)
    }
}

/// The name of an image with its digest in place of a tag.
fn pinned(image: &str, digests: &BTreeMap<String, String>) -> Result<String> {
    let good = |d: &&String| d.strip_prefix("sha256:").is_some_and(crate::image::is_hash);
    let digest = digests.get(image).filter(good).ok_or_else(|| {
        let text = "The digest of an image is not known.";
        Error::new(ErrorCode::EnvironmentImageNotAvailable, text).with("image", image)
    })?;
    let name = image.split('@').next().unwrap_or_default();
    let tag = name
        .rfind(':')
        .filter(|at| *at > name.rfind('/').unwrap_or(0));
    Ok(format!("{}@{digest}", &name[..tag.unwrap_or(name.len())]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn parse(text: &str) -> Result<Dockerfile> {
        let args = BTreeMap::from([("GIVEN".to_owned(), "9".to_owned())]);
        read(text.as_bytes(), &args, "linux/amd64")
    }

    fn write(text: &str) -> String {
        let file = parse(text).unwrap();
        let digests = file
            .images()
            .iter()
            .map(|i| ((*i).to_owned(), A.to_owned()))
            .collect();
        file.write(&digests).unwrap().replace(A, "A")
    }

    #[test]
    fn a_dockerfile_is_written_anew() {
        let text = "\u{feff}# syntax=docker/dockerfile:1\n\
            ARG V=12 W\n\
            arg X=\"$V\"\n\
            from --platform=$BUILDPLATFORM node:${X}-slim as Build\r\n\
            # a comment\n\
            run --mount=type=cache,target=/c --mount=type=cache,id=a,dst=/d a \\\n\
            \n   # within\n   b '<<<' $((1<<2)) \\  \n && c\n\
            COPY --chown=1:1 --from=quay.io/a/b:1 /x /y\n\
            FROM registry.example:5000/a@SHA AS two\n\
            FROM build\n\
            COPY --from=BUILD a b\n\
            COPY --from=0 --chmod=755 [\"a\", \"b\"]\n\
            ADD https://a.example/x.tar.gz /\n\
            HEALTHCHECK --interval=5s CMD x\n";
        assert_eq!(
            write(&text.replace("SHA", A)),
            "ARG V=12 W\n\
            ARG X=\"$V\"\n\
            FROM docker.io/library/node@A AS build\n\
            RUN a    b '<<<' $((1<<2))  && c\n\
            COPY --chown=1:1 --from=quay.io/a/b@A /x /y\n\
            FROM registry.example:5000/a@A AS two\n\
            FROM build\n\
            COPY --from=build a b\n\
            COPY --from=0 --chmod=755 [\"a\", \"b\"]\n\
            ADD https://a.example/x.tar.gz /\n\
            HEALTHCHECK --interval=5s CMD x\n"
        );
        let file = parse(&text.replace("SHA", A)).unwrap();
        assert_eq!(file.warnings.len(), 2);
        assert_eq!(file.warnings[0].0, 6);
        assert_eq!(
            file.base(None).unwrap(),
            Some("docker.io/library/node:12-slim")
        );
        assert!(
            file.base(Some("TWO"))
                .unwrap()
                .unwrap()
                .starts_with("registry.example:5000/a@")
        );
        assert_eq!(
            file.base(Some("x")).unwrap_err().detail["property"],
            "build.target"
        );
        assert_eq!(parse("FROM scratch").unwrap().base(None).unwrap(), None);
        // What was written is read as the same.
        assert_eq!(
            write(&write(&text.replace("SHA", A)).replace("@A", &format!("@{A}"))),
            write(&text.replace("SHA", A))
        );
    }

    #[test]
    fn another_escape_character_is_kept() {
        assert_eq!(
            write("# escape=`\nFROM a\nRUN a `\n b\\\nCMD x"),
            "# escape=`\nFROM docker.io/library/a@A\nRUN a  b\\\nCMD x\n"
        );
        // After the first other line it is a comment.
        assert_eq!(
            write("# x\n# escape=`\nFROM a\nRUN a \\\n b"),
            "FROM docker.io/library/a@A\nRUN a  b\n"
        );
        assert!(parse("# escape=x\nFROM a").is_err());
        assert!(parse("# escape=`\n# escape=\\\nFROM a").is_err());
    }

    #[test]
    fn every_other_form_is_refused_with_its_line() {
        for bad in [
            "RUN --mount=type=bind,target=/x a",
            "RUN --mount=type=secret,id=x a",
            "RUN --mount=type=ssh a",
            "RUN --mount=type=tmpfs,target=/x a",
            "RUN --mount=target=/x a",
            "RUN --mount=type=cache,from=x,target=/x a",
            "RUN --mount=type=cache,source=/x,target=/x a",
            "RUN --mount=type=cache,src=/x a",
            "RUN --mount=type=cache,type=bind a",
            "RUN --mount=type=cache,\"from=x\" a",
            "RUN --mount type=cache a",
            "RUN --mount=type=$X a",
            "RUN --network=host a",
            "RUN --security=insecure a",
            "RUN --mount=type=cache --x a",
            "RUN \\\n --network=host a",
            "RUN\u{a0}--network=host a",
            "RUN -- a",
            "RUN cat <<EOF\nEOF",
            "RUN 3<<-EOF cat",
            "RUN \\3<<EOF cat",
            "COPY <<EOF /x\nEOF",
            "ADD <<EOF /x",
            "COPY --link a b",
            "COPY --parents a b",
            "COPY --chown=\"a b\" a b",
            "ADD --from=x a b",
            "ADD --checksum=sha256:1 https://a.example/ b",
            "ADD git@github.com:a/b.git /x",
            "ADD https://a.example/b.git#main /x",
            "ADD [\"git://a.example/b\", \"/x\"]",
            "ADD ssh://a.example/b /x",
            "ADD github.com/a/b /x",
            "ONBUILD RUN a",
            "onbuild RUN a",
            "INCLUDE x",
            "FROM --platform=linux/arm64 a",
            "FROM --x a",
        ] {
            let error = parse(&format!("FROM a\n{bad}\n")).expect_err(bad);
            assert_eq!(error.code, ErrorCode::EnvironmentForbiddenProperty, "{bad}");
            assert_eq!(error.detail["line"], 2, "{bad}");
            assert_eq!(error.detail["property"], "build.dockerfile");
        }
        for (bad, line) in [
            ("", 1),
            ("ARG X", 1),
            ("RUN a", 1),
            ("FROM a b", 1),
            ("FROM $X", 1),
            ("ARG X\nFROM a:$X", 2),
            ("FROM a:${GIVEN}", 1),
            ("FROM \"a", 1),
            ("FROM a AS 1", 1),
            ("FROM a AS x\nFROM b AS X", 2),
            ("FROM A/B", 1),
            ("FROM a\nCOPY --from=$X a b", 2),
            ("FROM a\nCOPY --from=1 a b\nCOPY --from= a b", 3),
            ("FROM a\nRUN", 2),
            ("FROM a\nCOPY a", 2),
            ("FROM a\nRUN a \\\\\nUSER b", 2),
            ("FROM a\nRUN a \\", 0),
            ("FROM a\nRUN a\u{0}", 2),
            ("FROM a\nRUN a\rRUN b", 2),
        ] {
            match (parse(bad), line) {
                (Ok(_), 0) => {}
                (Ok(file), _) => panic!("{bad}: {file:?}"),
                (Err(error), line) => {
                    assert_eq!(error.code, ErrorCode::EnvironmentConfigInvalid, "{bad}");
                    assert_eq!(error.detail["line"], line, "{bad}");
                }
            }
        }
        assert!(parse("ARG GIVEN=1\nFROM a:${GIVEN}").unwrap().images()[0].ends_with(":9"));
        assert!(parse("FROM a:${NONE:-3}").unwrap().images()[0].ends_with(":3"));
        assert!(parse(&"FROM a\n".repeat(65)).is_err());
        assert!(parse(&format!("FROM a\n{}", "COPY --from=b a b\n".repeat(65))).is_err());
        assert!(parse(&format!("FROM a\n#{}", "x".repeat(LARGEST))).is_err());
        assert!(read(b"FROM a\nRUN \xff", &BTreeMap::new(), "linux/amd64").is_err());
    }

    #[test]
    fn an_image_without_a_digest_is_not_written() {
        let error = parse("FROM a")
            .unwrap()
            .write(&BTreeMap::new())
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::EnvironmentImageNotAvailable);
    }
}
