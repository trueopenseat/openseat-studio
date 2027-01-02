//! A directory of a test. It answers as an ordinary one, or as a script says.

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

/// Test values. They protect nothing.
pub const SERVICE: &str = "cn=studio,dc=test";
pub const SERVICE_PASSWORD: &str = "service test password";

/// What the Studio asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    StartTls,
    Bind(String, String),
    /// The base, the attribute and the value of the filter, and the cookie of
    /// a page.
    Search(String, String, String, Vec<u8>),
    Unbind,
}

/// What the directory does then.
#[derive(Clone)]
pub enum Does {
    /// These bytes come back.
    Says(Vec<u8>),
    /// These operations, each in a message.
    Answers(Vec<Vec<u8>>),
    Hangs,
    Cuts,
}

type Script = Box<dyn Fn(&Asked) -> Option<Does> + Send + Sync>;
pub type Values<'a> = &'a [(&'a str, &'a [&'a str])];

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match u8::try_from(content.len()) {
        Ok(length @ 0..=127) => out.push(length),
        _ => {
            out.push(0x84);
            out.extend(u32::try_from(content.len()).unwrap().to_be_bytes());
        }
    }
    out.extend(content);
    out
}

/// The end of an operation: its tag, a result code and a message.
pub fn end(tag: u8, code: u8, message: &str) -> Vec<u8> {
    let parts = [tlv(0x0a, &[code]), tlv(4, b""), tlv(4, message.as_bytes())];
    tlv(tag, &parts.concat())
}

pub const BIND: u8 = 0x61;
pub const DONE: u8 = 0x65;

/// The answer to a bind.
pub fn bound(code: u8, message: &str) -> Does {
    Does::Answers(vec![end(BIND, code, message)])
}

pub fn entry(dn: &str, attributes: Values<'_>) -> Vec<u8> {
    let attributes: Vec<u8> = attributes
        .iter()
        .flat_map(|(name, values)| {
            let values: Vec<u8> = values.iter().flat_map(|v| tlv(4, v.as_bytes())).collect();
            tlv(
                0x30,
                &[tlv(4, name.as_bytes()), tlv(0x31, &values)].concat(),
            )
        })
        .collect();
    tlv(
        0x64,
        &[tlv(4, dn.as_bytes()), tlv(0x30, &attributes)].concat(),
    )
}

pub fn referral() -> Vec<u8> {
    tlv(0x73, &tlv(4, b"ldap://elsewhere.test/dc=test"))
}

pub fn dn_of(name: &str) -> String {
    format!("uid={name},ou=people,dc=test")
}

/// The entry of a person whose `entryUUID` is `id-` and the name.
pub fn person(name: &str) -> Vec<u8> {
    let id = format!("id-{name}");
    let values: Values<'_> = &[
        ("entryUUID", &[&id]),
        ("uid", &[name]),
        ("uidNumber", &["5001"]),
        ("gidNumber", &["5002"]),
        (
            "memberOf",
            &["cn=staff,ou=groups,dc=test", "ou=other,dc=test"],
        ),
    ];
    entry(&dn_of(name), values)
}

/// `ana` and `ben` have the password `pw-` and their name. `twin` stands for
/// two entries.
fn ordinary(asked: &Asked) -> Does {
    let done = |mut found: Vec<Vec<u8>>| {
        found.push(end(DONE, 0, ""));
        Does::Answers(found)
    };
    match asked {
        Asked::StartTls => Does::Answers(vec![end(0x78, 0, "")]),
        Asked::Bind(dn, password) => {
            let people = ["ana", "ben"].map(|n| (dn_of(n), format!("pw-{n}")));
            let fits = (dn.as_str(), password.as_str()) == (SERVICE, SERVICE_PASSWORD)
                || people.iter().any(|(d, p)| (d, p) == (dn, password))
                // What RFC 4513 warns of.
                || password.is_empty();
            bound(if fits { 0 } else { 49 }, "")
        }
        Asked::Search(base, _, value, _) => match value.to_ascii_lowercase().as_str() {
            "ana" => done(vec![person("ana")]),
            "ben" => done(vec![person("ben")]),
            "twin" => done(vec![person("twin"), person("twin2")]),
            // The base of a search, or the own entry of a person.
            "objectclass" if base == &dn_of("ana") => done(vec![person("ana")]),
            "objectclass" => done(vec![entry(base, &[])]),
            _ => done(Vec::new()),
        },
        Asked::Unbind => Does::Cuts,
    }
}

pub struct Fake {
    port: u16,
    dir: PathBuf,
    asked: Arc<Mutex<Vec<(usize, Asked)>>>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fake {
    pub async fn start(script: impl Fn(&Asked) -> Option<Does> + Send + Sync + 'static) -> Self {
        let dir = std::env::temp_dir().join(format!("studio-ldap-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("password"), format!("{SERVICE_PASSWORD}\n")).unwrap();
        let made = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        std::fs::write(dir.join("ca.pem"), made.cert.pem()).unwrap();
        #[allow(deprecated)] // As the server.
        let ring = Arc::new(rustls::crypto::ring::default_provider());
        let key = PrivatePkcs8KeyDer::from(made.key_pair.serialize_der());
        let tls = rustls::ServerConfig::builder_with_provider(ring)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], PrivateKeyDer::from(key))
            .unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::<Mutex<Vec<(usize, Asked)>>>::default();
        let (script, log): (Arc<Script>, _) = (Arc::new(Box::new(script)), asked.clone());
        tokio::spawn(async move {
            for number in 0.. {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (script, log, tls) = (script.clone(), log.clone(), tls.clone());
                tokio::spawn(async move {
                    // The first byte of TLS is 22.
                    let mut first = [0];
                    let _ = stream.peek(&mut first).await;
                    let started = first != [22] && serve(&mut stream, number, &script, &log).await;
                    if (started || first == [22])
                        && let Ok(mut stream) = tls.accept(stream).await
                    {
                        serve(&mut stream, number, &script, &log).await;
                    }
                });
            }
        });
        Self { port, dir, asked }
    }

    /// One that has nothing special.
    pub async fn usual() -> Self {
        Self::start(|_| None).await
    }

    /// The keys that make the Studio sign in here without TLS.
    pub fn keys(&self, more: &str) -> String {
        self.address(
            "ldap",
            &format!("starttls = false\nallow_insecure_ldap = true\n{more}"),
        )
    }

    /// The same with this scheme, and with what else the test wants.
    pub fn address(&self, scheme: &str, more: &str) -> String {
        format!(
            "methods = [\"local\", \"ldap\"]\n[auth.ldap]\nurl = \"{scheme}://localhost:{}\"\n\
             bind_dn = \"{SERVICE}\"\nbind_password_file = \"{}\"\nuser_base = \"dc=test\"\n\
             user_filter = \"(uid={{username}})\"\ntimeout = \"1s\"\n{more}\n",
            self.port,
            self.dir.join("password").display(),
        )
    }

    /// The certificate of the directory.
    pub fn ca(&self) -> String {
        self.dir.join("ca.pem").display().to_string()
    }

    /// What was asked since the last look, with the number of the connection.
    pub fn asked(&self) -> Vec<(usize, Asked)> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }

    /// The names of the binds since the last look.
    pub fn binds(&self) -> Vec<String> {
        let binds = self
            .asked()
            .into_iter()
            .filter_map(|(_, asked)| match asked {
                Asked::Bind(dn, _) => Some(dn),
                _ => None,
            });
        binds.collect()
    }
}

/// Answers a connection to its end. `true` where TLS begins now.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    number: usize,
    script: &Script,
    log: &Mutex<Vec<(usize, Asked)>>,
) -> bool {
    loop {
        let Some(message) = read(stream).await else {
            return false;
        };
        let (_, id, rest) = take(&message);
        let (tag, operation, rest) = take(rest);
        let asked = understand(tag, operation, rest);
        log.lock().unwrap().push((number, asked.clone()));
        let answers = match script(&asked).unwrap_or_else(|| ordinary(&asked)) {
            Does::Cuts => return false,
            Does::Hangs => {
                std::future::pending::<()>().await;
                return false;
            }
            Does::Says(bytes) => {
                let _ = stream.write_all(&bytes).await;
                continue;
            }
            Does::Answers(all) => all,
        };
        for answer in answers {
            let message = tlv(0x30, &[tlv(2, id), answer].concat());
            if stream.write_all(&message).await.is_err() {
                return false;
            }
        }
        if asked == Asked::StartTls {
            return true;
        }
    }
}

fn understand(tag: u8, operation: &[u8], controls: &[u8]) -> Asked {
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
    match tag {
        0x42 => Asked::Unbind,
        0x77 => Asked::StartTls,
        0x60 => {
            let (_, _, rest) = take(operation);
            let (_, dn, rest) = take(rest);
            Asked::Bind(text(dn), text(take(rest).1))
        }
        0x63 => {
            let (_, base, mut rest) = take(operation);
            for _ in 0..5 {
                rest = take(rest).2;
            }
            let (kind, filter, _) = take(rest);
            let (attribute, value) = if kind == 0xa3 {
                let (_, attribute, rest) = take(filter);
                (text(attribute), text(take(rest).1))
            } else {
                // Whether an attribute is there.
                (String::new(), text(filter))
            };
            // The cookie is the last value of the one control.
            let mut cookie = Vec::new();
            if !controls.is_empty() {
                let (_, control, _) = take(take(controls).1);
                let mut rest = take(control).2;
                while !rest.is_empty() {
                    let (tag, value, next) = take(rest);
                    if tag == 4 {
                        cookie = take(take(take(value).1).2).1.to_vec();
                    }
                    rest = next;
                }
            }
            Asked::Search(text(base), attribute, value, cookie)
        }
        _ => panic!("an operation that the test does not know: {tag}"),
    }
}

/// The first element: its tag, its content and what follows.
fn take(bytes: &[u8]) -> (u8, &[u8], &[u8]) {
    let (length, start) = match bytes[1] {
        short @ 0..=127 => (usize::from(short), 2),
        long => {
            let digits = usize::from(long & 0x7f);
            let length = bytes[2..2 + digits]
                .iter()
                .fold(0, |n, d| n << 8 | usize::from(*d));
            (length, 2 + digits)
        }
    };
    let end = start + length;
    (bytes[0], &bytes[start..end], &bytes[end..])
}

/// The content of the next message.
async fn read<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let mut head = [0; 2];
    stream.read_exact(&mut head).await.ok()?;
    let mut length = usize::from(head[1]);
    if length > 127 {
        let mut digits = vec![0; length & 0x7f];
        stream.read_exact(&mut digits).await.ok()?;
        length = digits.iter().fold(0, |n, d| n << 8 | usize::from(*d));
    }
    let mut message = vec![0; length];
    stream.read_exact(&mut message).await.ok()?;
    Some(message)
}
