//! What is known about the hosts of sessions: CHK-ORIG (OPEN-05).

use super::Surroundings;
use super::host::live_sessions;
use super::report::{Area, Probe, with_code};
use super::settings::certificate;
use crate::catalogue::mirror;
use openseat_studio_proxy::ladder::Relation;
use openseat_studio_types::Handle;
use openseat_studio_types::config::{Config, Level};
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::session::SessionState;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

const DNS_DEADLINE: Duration = Duration::from_secs(10);

pub(super) async fn probes(
    config: &Config,
    around: &Surroundings,
    external: bool,
    out: &mut Vec<Probe>,
) {
    out.push(level(config, around));
    if external && let Some(domain) = &config.content.domain {
        out.push(dns(config, domain, around).await);
    }
    out.push(tls(config, around));
    out.push(Probe::ok(
        "CHK-ORIG-05",
        Area::Content,
        format!(
            "websocket intervals: ping {}, recheck {}",
            config.content.websocket_ping_interval, config.content.websocket_recheck_interval
        ),
    ));
    out.push(html(config));
    out.extend(extensions(config, around, external).await);
}

pub(super) const fn level_word(level: Level) -> &'static str {
    match level {
        Level::Full => "full",
        Level::Subdomain => "subdomain",
        Level::PerName => "per-name",
        Level::Path => "path",
    }
}

fn level(config: &Config, around: &Surroundings) -> Probe {
    const ID: &str = "CHK-ORIG-01";
    let level = config.content.level;
    let (name, host) = (level_word(level), &config.server.host);
    let Some(domain) = &config.content.domain else {
        return Probe::warning(
            ID,
            Area::Content,
            format!(
                "content level: {name}, sessions are served on {host} itself with no origin isolation at all"
            ),
        );
    };
    let list = match &around.suffixes {
        Ok(list) => list,
        Err(wrong) => {
            let file = config.content.public_suffix_list.display();
            return Probe::problem(
                ID,
                Area::Content,
                format!(
                    "content level: {name} is claimed, and nothing can tell how {domain} and {host} stand to each other, because {file} of content.public_suffix_list {wrong} ({})",
                    ErrorCode::ProxyLadderRefused
                ),
                format!(
                    "install the package publicsuffix, or let content.public_suffix_list name a file with the list instead of {file}"
                ),
            );
        }
    };
    let relation = list.relation(domain, host);
    let related = match relation {
        Relation::Separate => format!("{domain} separate from {host}"),
        Relation::SameSite => format!("{domain} and {host} are one site"),
    };
    let listed = if list.lists(domain) {
        format!("; the Public Suffix List has {domain}, so each session is a site of its own")
    } else {
        String::new()
    };
    match (level, relation) {
        (Level::Full, Relation::Separate) => Probe::ok(
            ID,
            Area::Content,
            format!("content level: {name}, {related}{listed}"),
        ),
        (Level::Full, Relation::SameSite) => Probe::problem(
            ID,
            Area::Content,
            format!(
                "content level: {name} is claimed, but {related}{listed} ({})",
                ErrorCode::ProxyLadderRefused
            ),
            "move content.domain to a separate registrable domain, or set content.level = \"subdomain\"",
        ),
        (Level::PerName, _) => Probe::warning(
            ID,
            Area::Content,
            format!("content level: {name}, {related}{listed}"),
        )
        .and("content level: per-name needs a DNS record and a certificate for each session, made after the session, and an open fails in the browser until they are there")
        .and("content level: per-name certificates publish the host names of sessions in Certificate Transparency logs"),
        _ => Probe::warning(
            ID,
            Area::Content,
            format!("content level: {name}, {related}{listed}"),
        )
        .and("content level: at subdomain, sessions are the same site as each other and as the Studio where they share its registrable domain")
        .and("content level: at subdomain, a session can set cookies for the shared parent domain, for every name without the prefix __Host-"),
    }
}

/// Asks DNS for hosts of sessions, and compares with the Studio host: both
/// have to lead to this server, or to the same proxy in front of it.
async fn dns(config: &Config, domain: &str, around: &Surroundings) -> Probe {
    const ID: &str = "CHK-ORIG-02";
    const FIX_WILDCARD: &str =
        "add a DNS record for the wildcard of content.domain with the address of server.host";
    let asked = async {
        let studio = match (around.resolve)(config.server.host.clone()).await {
            Resolved::To(studio) => studio,
            Resolved::Nowhere => return Err(format!("{} does not resolve", config.server.host)),
            Resolved::NoAnswer => return Ok(None),
        };
        let hosts: Vec<(String, String)> = if config.content.level == Level::PerName {
            let store = match &around.store {
                Ok(Some(store)) => store,
                Ok(None) => return Ok(Some("content DNS: no session runs".to_owned())),
                Err(error) => return Err(with_code(error)),
            };
            let live = live_sessions(store.as_ref(), None).await;
            live.map_err(|e| with_code(&e))?
                .iter()
                .filter(|s| s.state == SessionState::Running)
                .map(|s| {
                    let host = format!("{}.{domain}", s.handle);
                    (host, format!("the name of the session {}", s.id))
                })
                .collect()
        } else {
            let handle = Handle::random().map_err(|e| with_code(&e))?;
            let host = format!("{handle}.{domain}");
            vec![(host, format!("*.{domain}"))]
        };
        let count = hosts.len();
        let mut wrong = Vec::new();
        for (host, what) in hosts {
            match (around.resolve)(host).await {
                Resolved::To(found) if !found.is_disjoint(&studio) => {}
                Resolved::To(_) => wrong.push(format!("{what} resolves to another address")),
                Resolved::Nowhere => wrong.push(format!("{what} does not resolve")),
                Resolved::NoAnswer => return Ok(None),
            }
        }
        if !wrong.is_empty() {
            return Err(wrong.join(", "));
        }
        Ok(Some(if config.content.level == Level::PerName {
            format!("content DNS: the names of {count} running sessions resolve")
        } else {
            "content DNS: wildcard resolves".to_owned()
        }))
    };
    let none = || {
        Probe::not_run(
            ID,
            Area::Content,
            "content DNS: the resolver of this host gave no answer",
            "look at the resolver of this host, and run the command again",
        )
    };
    match tokio::time::timeout(DNS_DEADLINE, asked).await {
        Ok(Ok(Some(line))) => Probe::ok(ID, Area::Content, line),
        Ok(Ok(None)) | Err(_) => none(),
        Ok(Err(what)) => Probe::problem(
            ID,
            Area::Content,
            format!("content DNS: {what} ({})", ErrorCode::ProxyLadderRefused),
            if config.content.level == Level::PerName {
                "add a DNS record for each of these names with the address of server.host"
            } else {
                FIX_WILDCARD
            },
        ),
    }
}

/// What a name leads to.
pub(super) enum Resolved {
    To(BTreeSet<IpAddr>),
    /// DNS says that there is no such name.
    Nowhere,
    /// DNS says nothing.
    NoAnswer,
}

/// How a name is resolved. A test gives its own answers.
pub(super) type Resolve = fn(String) -> BoxFuture<'static, Resolved>;

/// Asks the resolver of this host.
pub(super) fn addresses(host: String) -> BoxFuture<'static, Resolved> {
    Box::pin(ask(host))
}

async fn ask(host: String) -> Resolved {
    match tokio::net::lookup_host((host, 443)).await {
        Ok(found) => {
            let found: BTreeSet<IpAddr> = found.map(|a| a.ip()).collect();
            if found.is_empty() {
                Resolved::Nowhere
            } else {
                Resolved::To(found)
            }
        }
        // The library gives the difference in its text alone.
        Err(error) if error.to_string().contains("not known") => Resolved::Nowhere,
        Err(error) if error.to_string().contains("No address") => Resolved::Nowhere,
        Err(_) => Resolved::NoAnswer,
    }
}

fn tls(config: &Config, around: &Surroundings) -> Probe {
    const ID: &str = "CHK-ORIG-03";
    let now = around.clock.now();
    let studio = &config.server.host;
    match (
        &config.content.domain,
        &config.content.tls,
        &config.server.tls,
    ) {
        (Some(domain), Some(files), _) => {
            let names = format!("*.{domain}");
            certificate(
                ID,
                Area::Content,
                "content",
                files,
                now,
                "content TLS: wildcard certificate",
                |c| c.covers(domain),
                &names,
            )
        }
        (None, _, Some(files)) => certificate(
            ID,
            Area::Content,
            "server",
            files,
            now,
            &format!("content TLS: certificate of the Studio host {studio}"),
            |c| c.names(studio),
            studio,
        ),
        _ => Probe::not_applicable(
            ID,
            Area::Content,
            "content TLS: no certificate configured, so a reverse proxy is assumed to end TLS",
        ),
    }
}

/// CHK-ORIG-04. Its warning is the first line of the report.
pub(super) fn unsafe_settings(config: &Config) -> Probe {
    const ID: &str = "CHK-ORIG-04";
    match config
        .warnings()
        .into_iter()
        .find(|w| w.starts_with("content."))
    {
        Some(warning) => Probe::warning(ID, Area::Content, warning),
        None => Probe::ok(ID, Area::Content, "unsafe content settings: none"),
    }
}

fn html(config: &Config) -> Probe {
    const ID: &str = "CHK-ORIG-06";
    if config.content.level == Level::Path {
        Probe::warning(ID, Area::Content, "html origin refused at the path level")
    } else {
        Probe::ok(ID, Area::Content, "html origin: available")
    }
}

/// CHK-STYP-04. The list and the address are judged when the file is read.
/// What the mirror holds is another host's business and needs the flag.
async fn extensions(config: &Config, around: &Surroundings, external: bool) -> Option<Probe> {
    const ID: &str = "CHK-STYP-04";
    let list = &config.extensions.allow_list;
    let Some(url) = &config.extensions.gallery_url else {
        return Some(Probe::ok(
            ID,
            Area::SessionTypes,
            "extensions: off, no gallery configured",
        ));
    };
    if !external {
        return None;
    }
    let errors = mirror::compare(url, list, &around.catalogue.inventory()).await;
    let line = format!("extensions: mirror {url}, {} allow-listed", list.len());
    if errors.is_empty() {
        return Some(Probe::ok(ID, Area::SessionTypes, line));
    }
    let lines = errors.iter().map(with_code).collect();
    let silent = errors
        .iter()
        .all(|e| e.code == ErrorCode::SessionTypeGalleryUnavailable);
    let fix = "correct extensions.gallery_url and extensions.allow_list, or what the mirror holds";
    let mut probe = if silent {
        Probe::not_run(ID, Area::SessionTypes, "", fix)
    } else {
        Probe::problem(ID, Area::SessionTypes, "", fix)
    };
    probe.lines = lines;
    Some(probe)
}
