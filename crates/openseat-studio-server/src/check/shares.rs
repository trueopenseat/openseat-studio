//! What may be shared and what is: CHK-SHAR-01, CHK-SHAR-02 and CHK-SHAR-06
//! (SHAR-03, LINK-04).

use super::Surroundings;
use super::report::{Area, Probe, with_code};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::Error;
use openseat_studio_types::sharing::{Audience, Ceiling};
use openseat_studio_types::units::Duration;
use std::collections::BTreeMap;

const CEILINGS: &str = "CHK-SHAR-01";
const LINKS: &str = "CHK-SHAR-02";

pub(super) async fn probes(config: &Config, around: &Surroundings, out: &mut Vec<Probe>) {
    out.push(ceilings(config));
    out.push(links(config));
    out.push(grants(config, around).await);
}

/// An operator who closed sharing and one who opened public links must not
/// read the same line, so it says which groups get how far.
fn ceilings(config: &Config) -> Probe {
    let sharing = &config.sharing;
    let default = sharing.default_ceiling;
    let groups = |wanted: Ceiling| -> Vec<&str> {
        let these = sharing.group_ceilings.iter().filter(|(_, c)| *c == wanted);
        these.map(|(group, _)| group.as_str()).collect()
    };
    let every = sharing.group_ceilings.iter().map(|(_, c)| *c);
    if every.chain([default]).all(|c| c == Ceiling::Off) {
        return Probe::ok(
            CEILINGS,
            Area::Sharing,
            "sharing ceiling: off for everybody, sharing is switched off and no port can be opened",
        );
    }
    let public = groups(Ceiling::PublicLink);
    let links = match (default == Ceiling::PublicLink, public.is_empty()) {
        (true, _) => "for everybody whose groups set no lower ceiling".to_owned(),
        (false, true) => "off".to_owned(),
        (false, false) => format!("for {}", public.join(", ")),
    };
    let mut line = format!(
        "sharing ceiling: default {}, {} group ceilings, public links {links}",
        default.as_str(),
        sharing.group_ceilings.len(),
    );
    let off = groups(Ceiling::Off);
    if !off.is_empty() {
        line.push_str(&format!(", sharing off for {}", off.join(", ")));
    }
    Probe::ok(CEILINGS, Area::Sharing, line)
}

fn links(config: &Config) -> Probe {
    let sharing = &config.sharing;
    let max = sharing.link_max_expiry;
    let line = format!(
        "public links: default expiry {}, maximum {max}, rate {} per link and {} per source each minute",
        sharing.link_default_expiry,
        sharing.requests_per_minute_per_link,
        sharing.requests_per_minute_per_source,
    );
    if max.millis() > Duration::days(30).millis() {
        let why = "sharing.public_link_max_expiry is above 30 days, so a link that got around stays open for long";
        return Probe::warning(LINKS, Area::Sharing, format!("{line}; {why}"));
    }
    Probe::ok(LINKS, Area::Sharing, line)
}

/// The proxy refuses what is above the ceiling already. This names it.
async fn grants(config: &Config, around: &Surroundings) -> Probe {
    const ID: &str = "CHK-SHAR-06";
    let unknown = |error: &Error| {
        let line = format!("sharing grants: not known, {}", with_code(error));
        Probe::not_run(ID, Area::Sharing, line, "make the store readable")
    };
    let store = match &around.store {
        Ok(Some(store)) => store,
        Ok(None) => {
            let line = "sharing grants: there is no store before the first start";
            return Probe::not_applicable(ID, Area::Sharing, line);
        }
        Err(error) => return unknown(error),
    };
    let standing = match store.standing_grants().await {
        Ok(standing) => standing,
        Err(error) => return unknown(&error),
    };
    let now = around.clock.now();
    let (mut live, mut bad) = (0, Vec::new());
    for one in &standing {
        let grant = &one.grant;
        let place = format!("port {} of the session {}", grant.port, grant.session_id);
        let ceiling = config.sharing.ceiling(&one.owner_groups);
        let audience = grant.audience.as_str();
        if grant.is_expired(now) {
            if grant.audience == Audience::PublicLink {
                bad.push(format!("the public link to {place} has expired"));
            }
            continue;
        }
        live += 1;
        if !ceiling.allows(grant.audience) {
            bad.push(format!(
                "the {audience} share of {place} is above the ceiling {} of its owner, so it lets nobody in: end the share or raise the ceiling",
                ceiling.as_str()
            ));
        }
    }
    if bad.is_empty() {
        let line = format!("sharing grants: {live} live, all within the ceiling");
        return Probe::ok(ID, Area::Sharing, line);
    }
    let line = format!("sharing grants: {live} live, {} of no use", bad.len());
    let probe = Probe::warning(ID, Area::Sharing, line);
    bad.into_iter().fold(probe, |probe, what| {
        probe.and(format!("sharing grants: {what}"))
    })
}

/// The probes here that a problem of the file belongs to.
pub(super) fn problems(errors: &[Error]) -> Vec<Probe> {
    let mut found: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for error in errors {
        let key = error.detail.get("key").and_then(|key| key.as_str());
        let id = match key {
            Some("sharing.default_ceiling" | "sharing.group_ceilings") => CEILINGS,
            Some(key) if key.starts_with("sharing.public_link_") => LINKS,
            _ => continue,
        };
        found.entry(id).or_default().push(with_code(error));
    }
    let probe = |(id, lines): (&str, Vec<String>)| {
        let mut probe = Probe::problem(id, Area::Sharing, "", "correct the key at that line");
        probe.lines = lines;
        probe
    };
    found.into_iter().map(probe).collect()
}
