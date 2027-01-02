//! Markup. The one rule: a value reaches a page only through [`html!`], and
//! the macro escapes everything that is not [`Html`] already.

use openseat_studio_types::time::Timestamp;
use std::fmt::{self, Display, Write};

/// Finished markup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Html(String);

impl Html {
    /// Markup that the program itself holds. Never a value from outside.
    pub fn fixed(markup: &'static str) -> Self {
        Self(markup.to_owned())
    }

    /// The result of [`html!`], which has escaped its values.
    pub fn assembled(markup: String) -> Self {
        Self(markup)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl FromIterator<Html> for Html {
    fn from_iter<I: IntoIterator<Item = Html>>(parts: I) -> Self {
        Self(parts.into_iter().map(|part| part.0).collect())
    }
}

/// How a value stands in a page.
pub trait Show {
    fn show(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result;
}

/// Writes the value of a named argument of [`html!`].
pub struct Shown<'a, T: ?Sized>(pub &'a T);

impl<T: Show + ?Sized> Display for Shown<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.show(f)
    }
}

impl Show for Html {
    fn show(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

impl<T: Show> Show for Option<T> {
    fn show(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_ref().map_or(Ok(()), |value| value.show(out))
    }
}

impl<T: Show + ?Sized> Show for &T {
    fn show(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        (**self).show(out)
    }
}

impl Show for str {
    /// Escapes for text and for a quoted attribute. A character that acts on
    /// the page, such as one that turns the direction of the text, is made
    /// visible, because names and log lines are the text of other people.
    fn show(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.chars() {
            match c {
                '&' => out.write_str("&amp;")?,
                '<' => out.write_str("&lt;")?,
                '>' => out.write_str("&gt;")?,
                '"' => out.write_str("&quot;")?,
                '\'' => out.write_str("&#39;")?,
                '\n' | '\t' => out.write_char(c)?,
                '\u{61c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}' => write!(out, "⟨{:x}⟩", u32::from(c))?,
                c if c.is_control() => write!(out, "⟨{:x}⟩", u32::from(c))?,
                c => out.write_char(c)?,
            }
        }
        Ok(())
    }
}

impl Show for String {
    fn show(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().show(out)
    }
}

macro_rules! numbers {
    ($($kind:ty)*) => { $(
        impl Show for $kind {
            fn show(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                Display::fmt(self, out)
            }
        }
    )* };
}
numbers!(u16 u32 u64 usize);

/// Makes [`Html`] from a literal with named values: `html!("<p>{who}</p>",
/// who = name)`. Each value is escaped. A name that is not given is a compile
/// error, so nothing gets in past the escape: `concat!` switches the captures
/// of `format!` off.
macro_rules! html {
    ($markup:literal $(, $name:ident = $value:expr)* $(,)?) => {
        $crate::web::html::Html::assembled(format!(
            concat!($markup) $(, $name = $crate::web::html::Shown(&$value))*
        ))
    };
}
pub(crate) use html;

/// The icons, drawn as those of the Hub's dashboard. An icon is hidden from
/// screen readers, so it always stands beside a word.
#[derive(Clone, Copy)]
pub enum Icon {
    Grid,
    Plus,
    Key,
    Out,
    Play,
    Stop,
    Trash,
    Back,
    Open,
    Screen,
    Clock,
    Shield,
}

impl Show for Icon {
    fn show(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shape = match self {
            Self::Grid => {
                r#"<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>"#
            }
            Self::Plus => r#"<path d="M12 5v14M5 12h14"/>"#,
            Self::Key => r#"<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M16 7l3 3"/>"#,
            Self::Out => {
                r#"<path d="M9 4H5a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h4M14 8l4 4-4 4M18 12H9"/>"#
            }
            Self::Play => r#"<path d="M7 4v16l13-8z"/>"#,
            Self::Clock => r#"<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>"#,
            Self::Shield => {
                r#"<path d="M12 3.5 19 6v5.5c0 4.3-2.8 7.4-7 9-4.2-1.6-7-4.7-7-9V6z"/><path d="m9 11.8 2.2 2.2 3.8-4"/>"#
            }
            Self::Stop => r#"<rect x="6" y="6" width="12" height="12" rx="2"/>"#,
            Self::Trash => r#"<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v5M14 11v5"/>"#,
            Self::Back => r#"<path d="m15 5-7 7 7 7"/>"#,
            Self::Open => {
                r#"<path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>"#
            }
            Self::Screen => {
                r#"<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8M12 17v4"/>"#
            }
        };
        write!(
            out,
            r#"<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">{shape}</svg>"#
        )
    }
}

/// The initials of a name on one of eight colours, which the name chooses.
pub fn tile(name: &str) -> Html {
    let sum = name
        .chars()
        .fold(0u32, |sum, c| (sum * 31 + u32::from(c)) % 997);
    let initials: String = name
        .split(|c: char| !c.is_alphanumeric())
        .filter_map(|word| word.chars().next())
        .take(2)
        .flat_map(char::to_uppercase)
        .collect();
    html!(
        r#"<span class="tile t{colour}" aria-hidden="true">{initials}</span>"#,
        colour = sum % 8,
        initials = if initials.is_empty() { "?" } else { &initials },
    )
}

/// A time as a person reads it, with the exact time on the element. The
/// script of the page turns the title into the person's own time zone.
pub fn moment(at: Timestamp, now: Timestamp) -> Html {
    let text = at.to_string();
    html!(
        r#"<time datetime="{at}" title="{exact} UTC">{words}</time>"#,
        at = text,
        exact = text[..19].replace('T', " "),
        words = relative(at, now),
    )
}

fn relative(at: Timestamp, now: Timestamp) -> String {
    let ahead = at > now;
    let span = if ahead { at.since(now) } else { now.since(at) }.as_secs();
    let (count, unit) = match span {
        0..60 => return if ahead { "in a moment" } else { "just now" }.to_owned(),
        60..3600 => (span / 60, "minute"),
        3600..86_400 => (span / 3600, "hour"),
        _ => (span / 86_400, "day"),
    };
    let plural = if count == 1 { "" } else { "s" };
    if ahead {
        format!("in {count} {unit}{plural}")
    } else {
        format!("{count} {unit}{plural} ago")
    }
}

/// Encodes a value for a query or for one segment of a path.
pub fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Reads `application/x-www-form-urlencoded` text: a body or a query. `None`
/// where an escape is broken, or the result is not UTF-8 or has a zero
/// character, which no text of a request has (DATA-01).
pub fn decode_pairs(text: &str) -> Option<Vec<(String, String)>> {
    text.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            Some((decode(name)?, decode(value)?))
        })
        .collect()
}

fn decode(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'+' => b' ',
            b'%' => {
                let high = char::from(bytes.next()?).to_digit(16)?;
                let low = char::from(bytes.next()?).to_digit(16)?;
                u8::try_from(high * 16 + low).ok()?
            }
            other => other,
        });
    }
    String::from_utf8(out)
        .ok()
        .filter(|text| !text.contains('\0'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn every_value_is_escaped() {
        let bad = r#"<img src=x onerror="a('b')">&"#;
        let page = html!(r#"<p title="{t}">{t}</p>"#, t = bad).into_string();
        assert_eq!(page.matches('<').count(), 2);
        assert!(!page.contains("('"));
        assert_eq!(
            html!("{x}", x = "a\u{202e}b\u{1b}\nc").into_string(),
            "a⟨202e⟩b⟨1b⟩\nc"
        );
        let inner = html!("<b>{x}</b>", x = "&");
        assert_eq!(
            html!("{inner}{none}", inner = inner, none = None::<Html>).into_string(),
            "<b>&amp;</b>"
        );
    }

    #[test]
    fn times_read_in_words() {
        let now = Timestamp::from_millis(1_700_000_000_000);
        let before = |s| relative(now.minus(Duration::from_secs(s)), now);
        assert_eq!(before(0), "just now");
        assert_eq!(before(60), "1 minute ago");
        assert_eq!(before(7300), "2 hours ago");
        assert_eq!(before(90_000), "1 day ago");
        assert_eq!(
            relative(now.plus(Duration::from_secs(3 * 86_400)), now),
            "in 3 days"
        );
    }

    #[test]
    fn forms_are_read_strictly() {
        let text = "a=1&b=x+y%26&a=%C3%A9&c";
        let pairs = decode_pairs(text).unwrap();
        let pairs: Vec<_> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(pairs, [("a", "1"), ("b", "x y&"), ("a", "é"), ("c", "")]);
        assert_eq!(decode_pairs("a=%FF"), None);
        assert_eq!(decode_pairs("a=%2"), None);
        assert_eq!(decode_pairs("a=b%00c"), None);
        assert_eq!(decode_pairs("a=b\0c"), None);
        let odd = "/a b?c=ä&d=/";
        assert_eq!(decode(&encode(odd)).unwrap(), odd);
    }
}
