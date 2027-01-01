//! One connection to the directory, over `ldap3`.

use super::directory::Directory;
use crate::provider::{Failed, unreached, unusable};
use ldap3::controls::{Control, ControlType, PagedResults};
use ldap3::{LdapConnAsync, LdapConnSettings, LdapResult, Scope, SearchEntry, StdStream};
use openseat_studio_types::config::Protection;
use openseat_studio_types::secret::Secret;
use std::io::{Error as IoError, ErrorKind};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

type Result<T> = std::result::Result<T, Failed>;

/// The end of a search whose base is on other servers (referral). None of them
/// is asked.
const REFERRAL: u32 = 10;
/// The most bytes of an answer to the request for TLS.
const MAX_ANSWER: usize = 4096;
/// The longest that the farewell may take. Nothing depends on it.
const FAREWELL: Duration = Duration::from_secs(1);

pub(super) struct Connection {
    ldap: ldap3::Ldap,
    /// It reads and writes. It ends with the connection, whatever the
    /// directory does.
    driver: JoinHandle<()>,
    /// How long the directory may take for a request.
    limit: Duration,
    page_size: i32,
}

/// What a search found.
#[derive(Default)]
pub(super) struct Found {
    pub(super) entries: Vec<SearchEntry>,
    /// The directory named other servers in place of an answer.
    elsewhere: bool,
}

impl Found {
    /// The entries, where the directory has an answer of its own. Without
    /// one it is not known that there are none.
    pub(super) fn answered(self) -> Result<Vec<SearchEntry>> {
        if self.elsewhere {
            return Err(unusable(
                "a search",
                "the directory names other servers for it",
            ));
        }
        Ok(self.entries)
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

fn silent(what: &'static str) -> impl FnOnce(tokio::time::error::Elapsed) -> Failed {
    move |_| unreached(what, "it did not answer in time")
}

impl Connection {
    /// Connects, and checks the certificate before anything is asked.
    pub(super) async fn open(directory: &Directory) -> Result<Self> {
        const WHAT: &str = "the connection to the directory";
        let limit = directory.config.timeout.std();
        let made = tokio::time::timeout(limit, connect(directory)).await;
        let made = made.map_err(silent(WHAT))?;
        let (connection, ldap) = made.map_err(|error| unreached(WHAT, error.to_string()))?;
        Ok(Self {
            ldap,
            // The next request tells how it ended.
            driver: tokio::spawn(async move { drop(connection.drive().await) }),
            limit,
            page_size: i32::try_from(directory.config.page_size).unwrap_or(i32::MAX),
        })
    }

    /// A simple bind. A name or a password that is empty makes an anonymous
    /// one, which many servers accept, so neither is ever sent (RFC 4513).
    pub(super) async fn bind(&mut self, dn: &str, password: &Secret) -> Result<LdapResult> {
        const WHAT: &str = "a bind";
        if dn.is_empty() || password.expose().is_empty() {
            return Err(unreached(WHAT, "a name or a password is empty"));
        }
        let answer = self.ldap.simple_bind(dn, password.expose());
        let answer = tokio::time::timeout(self.limit, answer).await;
        answer
            .map_err(silent(WHAT))?
            .map_err(|error| unreached(WHAT, error.to_string()))
    }

    /// The entries that a filter finds, up to `most` of them. All pages
    /// together are one request, so that a directory that sends a little now
    /// and then does not hold a sign-in for ever.
    pub(super) async fn search(
        &mut self,
        base: &str,
        scope: Scope,
        filter: &str,
        attributes: &[&str],
        most: usize,
    ) -> Result<Found> {
        let limit = self.limit;
        let pages = self.pages(base, scope, filter, attributes, most);
        let found = tokio::time::timeout(limit, pages).await;
        found.map_err(silent("a search"))?
    }

    async fn pages(
        &mut self,
        base: &str,
        scope: Scope,
        filter: &str,
        attributes: &[&str],
        most: usize,
    ) -> Result<Found> {
        let cut = |error: ldap3::LdapError| unreached("a search", error.to_string());
        let mut found = Found::default();
        let mut cookie = Vec::new();
        loop {
            let size = self.page_size;
            self.ldap.with_controls(PagedResults { size, cookie });
            let page = self.ldap.streaming_search(base, scope, filter, attributes);
            let mut page = page.await.map_err(cut)?;
            while let Some(entry) = page.next().await.map_err(cut)? {
                // A part of the tree on another server. Active Directory names
                // some beside each answer about a whole domain.
                if entry.is_ref() || entry.is_intermediate() {
                    continue;
                }
                found.entries.push(SearchEntry::construct(entry));
                if found.entries.len() == most {
                    return Ok(found);
                }
            }
            let end = page.finish().await;
            match end.rc {
                0 => {}
                REFERRAL => found.elsewhere = true,
                rc => {
                    let why = format!("the directory gave the result {rc}");
                    return Err(unusable("a search", why));
                }
            }
            // A server without pages sends all at once and no such control.
            cookie = end.ctrls.iter().find_map(next_page).unwrap_or_default();
            if cookie.is_empty() {
                return Ok(found);
            }
        }
    }

    /// Says farewell, as the protocol wants it.
    pub(super) async fn close(mut self) {
        let _ = tokio::time::timeout(FAREWELL, self.ldap.unbind()).await;
    }
}

fn next_page(control: &Control) -> Option<Vec<u8>> {
    let Control(Some(ControlType::PagedResults), raw) = control else {
        return None;
    };
    raw.val.as_ref()?;
    Some(raw.parse::<PagedResults>().cookie)
}

async fn connect(
    directory: &Directory,
) -> std::result::Result<(LdapConnAsync, ldap3::Ldap), ldap3::LdapError> {
    let config = &directory.config;
    let mut stream = TcpStream::connect((config.host.as_str(), config.port)).await?;
    if config.protection == Protection::StartTls {
        start_tls(&mut stream).await?;
    }
    // From here on both ways to TLS are the same for the library.
    let scheme = match config.protection {
        Protection::Tls | Protection::StartTls => "ldaps",
        Protection::None => "ldap",
    };
    let mut settings = LdapConnSettings::new().set_std_stream(StdStream::Tcp(stream.into_std()?));
    if let Some(tls) = &directory.tls {
        settings = settings.set_config(tls.clone());
    }
    let url = format!("{scheme}://{}:{}", config.host, config.port);
    LdapConnAsync::with_settings(settings, &url).await
}

/// Asks for TLS (RFC 4511, 4.14). The library could, but this answer comes
/// before anything is protected: its reader goes as deep as the answer is
/// nested, and with that anybody on the way could end the whole server.
async fn start_tls(stream: &mut TcpStream) -> std::io::Result<()> {
    const REQUEST: &[u8] = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037";
    let bad = |what: &str| IoError::new(ErrorKind::InvalidData, format!("StartTLS: {what}"));
    stream.write_all(REQUEST).await?;
    let mut answer = Vec::new();
    while element(&answer).is_none() {
        if answer.len() > MAX_ANSWER || stream.read_buf(&mut answer).await? == 0 {
            return Err(bad("the answer is cut or too long"));
        }
    }
    let (_, message, rest) = element(&answer).ok_or_else(|| bad("no answer"))?;
    if !rest.is_empty() {
        // What came before TLS would count as if it had come through it.
        return Err(bad("more than an answer came"));
    }
    let result = element(message).and_then(|(_, _, rest)| element(rest));
    match result.and_then(|(_, result, _)| element(result)) {
        Some((0x0a, [0], _)) => Ok(()),
        _ => Err(bad("the directory refused it")),
    }
}

/// The first element of BER: its tag, its content and what follows. `None`
/// while it is not whole.
fn element(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&[tag, length], rest) = bytes.split_first_chunk()?;
    let (length, rest) = match length {
        0..=0x7f => (usize::from(length), rest),
        0x81..=0x84 => {
            let (digits, rest) = rest.split_at_checked(usize::from(length & 0x7f))?;
            let length = digits.iter().fold(0, |n, d| n << 8 | usize::from(*d));
            (length, rest)
        }
        _ => return None,
    };
    let (content, rest) = rest.split_at_checked(length)?;
    Some((tag, content, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_element_is_whole_or_none() {
        assert_eq!(element(b"\x30\x01a"), Some((0x30, &b"a"[..], &b""[..])));
        // Active Directory writes every length with four bytes.
        let long = b"\x30\x84\x00\x00\x00\x02abc";
        assert_eq!(element(long), Some((0x30, &b"ab"[..], &b"c"[..])));
        for bytes in [
            &b""[..],
            b"\x30",
            b"\x30\x02a",
            b"\x30\x84\x00",
            b"\x30\x80a",
        ] {
            assert_eq!(element(bytes), None, "{bytes:?}");
        }
        let huge = b"\x30\x84\xff\xff\xff\xffa";
        assert_eq!(element(huge), None);
    }
}
