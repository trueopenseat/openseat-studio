//! What reaches a session beside its own page: CHK-SHAR (SSH-02, SSH-04).

use super::content::level_word;
use super::report::{Area, Probe};
use crate::catalogue::Catalogue;
use openseat_studio_types::config::{Config, Level};
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::sharing::{Audience, Ceiling};

pub(super) fn probes(config: &Config, catalogue: &Catalogue, out: &mut Vec<Probe>) {
    out.push(ladder(config));
    out.push(ssh(config));
    out.push(editors(catalogue));
}

/// CHK-SHAR-03.
fn ladder(config: &Config) -> Probe {
    const ID: &str = "CHK-SHAR-03";
    let ceilings = config.sharing.group_ceilings.iter().map(|(_, c)| *c);
    let widest = ceilings.fold(config.sharing.default_ceiling, Ceiling::max);
    if config.content.level == Level::Path {
        let ssh = if config.ssh.enabled {
            format!("off ({})", ErrorCode::SshLadderRefused)
        } else {
            "off".to_owned()
        };
        let line = format!(
            "sharing at ladder level path: audiences none ({}), ssh {ssh}",
            ErrorCode::ProxyLadderRefused
        );
        if widest < Ceiling::PublicLink {
            return Probe::ok(ID, Area::Sharing, line);
        }
        return Probe::warning(
            ID,
            Area::Sharing,
            format!(
                "{line}; [sharing] allows public_link, which content.level \"path\" refuses: raise the level or lower the ceiling"
            ),
        );
    }
    let audiences: Vec<&str> = Audience::ALL
        .iter()
        .filter(|audience| widest.allows(**audience))
        .map(|audience| audience.as_str())
        .collect();
    let audiences = match audiences.is_empty() {
        true => "none".to_owned(),
        false => audiences.join(", "),
    };
    let ssh = if config.offers_ssh() { "on" } else { "off" };
    let level = level_word(config.content.level);
    Probe::ok(
        ID,
        Area::Sharing,
        format!("sharing at ladder level {level}: audiences {audiences}, ssh {ssh}"),
    )
}

/// CHK-SHAR-04. The limits are judged when the file is read.
fn ssh(config: &Config) -> Probe {
    const ID: &str = "CHK-SHAR-04";
    if !config.ssh.enabled {
        return Probe::ok(ID, Area::Sharing, "ssh: disabled");
    }
    if config.ssh.agent_forwarding {
        return Probe::warning(
            ID,
            Area::Sharing,
            "ssh: enabled, agent forwarding on: ssh.agent_forwarding is true, so programs in a session can use the keys of an owner who forwards their agent",
        );
    }
    Probe::ok(ID, Area::Sharing, "ssh: enabled, agent forwarding off")
}

/// CHK-SHAR-05: no session type brings the server of a desktop editor.
fn editors(catalogue: &Catalogue) -> Probe {
    const ID: &str = "CHK-SHAR-05";
    let bad: Vec<String> = catalogue
        .definitions()
        .filter(|(_, d)| {
            d.is_err_and(|e| e.code == ErrorCode::SessionTypeForbiddenProduct)
        })
        .map(|(name, _)| {
            format!(
                "The definition of the session type {name} names the server of a desktop editor ({})",
                ErrorCode::SessionTypeForbiddenProduct
            )
        })
        .collect();
    if bad.is_empty() {
        return Probe::ok(
            ID,
            Area::Sharing,
            "editor components: none provided by a session type",
        );
    }
    let fix = "remove the definition, or the component from it";
    let mut probe = Probe::problem(ID, Area::Sharing, "", fix);
    probe.lines = bad;
    probe
}
