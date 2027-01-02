//! What the operator has to put into a mirror: CHK-OPS-03. It reads the list
//! of the operator and asks no mirror.

use super::report::{Area, Probe};
use crate::catalogue::offline::Inventory;
use openseat_studio_types::config::Config;
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::names::ARTEFACTS_FILE;
use openseat_studio_types::offline::{Artefact, ArtefactKind, Present};

const ID: &str = "CHK-OPS-03";
/// The form of an entry, for no document may be needed to repair an
/// installation without a network.
const FORM: &str = "[[artefacts]] and below it kind = \"image\" or \"extension\", artefact = \"registry.example.org/name\" or \"publisher.name@1.2.3\", and digest = \"sha256:...\"";
/// What a product asks by itself, which is no artefact.
const PLUTO: &str = "offline: Pluto asks pkg.julialang.org for its list of packages when a person opens a notebook, unless the program julia of the host or the image sets JULIA_PKG_OFFLINE=true";

pub(super) fn probe(config: &Config, inventory: &Inventory) -> Probe {
    let probe = artefacts(config, inventory);
    if config.session_types.iter().any(|t| t == "pluto") {
        return probe.and(PLUTO);
    }
    probe
}

fn artefacts(config: &Config, inventory: &Inventory) -> Probe {
    let needed = inventory.needed(config);
    if let (Some(mut why), false) = (inventory.problem(), needed.is_empty()) {
        if matches!(inventory, Inventory::Unusable(_)) {
            why = format!("{why} ({})", ErrorCode::ConfigBadValue);
        }
        let first = format!(
            "offline: nobody can tell what the mirrors have, and no session starts from an image, because {why}"
        );
        let lines = needed
            .iter()
            .map(|a| format!("offline: needed: {}", name(a)));
        let fix = format!("name each of them in {ARTEFACTS_FILE} with {FORM}");
        let mut probe = Probe::not_run(ID, Area::Operations, first, fix);
        probe.lines.extend(lines);
        return probe;
    }
    let mut lines: Vec<String> = needed
        .iter()
        .filter(|a| a.present != Present::True)
        .map(|a| {
            let why = match (&a.digest, &a.mirror) {
                (None, _) if a.kind == ArtefactKind::Extension => "has no digest in the list",
                (None, _) => "is named by a tag and not by its digest",
                (_, None) => "is in no mirror of the site",
                _ => "is not in the mirror",
            };
            format!(
                "offline: {} {why} ({})",
                name(a),
                ErrorCode::OfflineArtefactMissing
            )
        })
        .collect();
    let is_whole = lines.is_empty();
    lines.extend(inventory.tagged().map(|e| {
        format!(
            "offline: the mirror has the tag {} beside {}@{}; no launch follows a tag",
            e.tags.join(", "),
            e.artefact,
            e.digest
        )
    }));
    if !lines.is_empty() {
        let mut probe = Probe::warning(ID, Area::Operations, "");
        if !is_whole {
            let fix = format!(
                "put each of them into the mirror by its digest, and name it in {ARTEFACTS_FILE} with {FORM}"
            );
            probe = Probe::problem(ID, Area::Operations, "", fix);
        }
        probe.lines = lines;
        return probe;
    }
    let line = if needed.is_empty() {
        "offline: no artefact would need the network"
    } else {
        "offline: every artefact in an operator mirror by digest, none would need the network"
    };
    Probe::ok(ID, Area::Operations, line)
}

/// How a line names an artefact: by its digest, and by where it is expected.
fn name(artefact: &Artefact) -> String {
    let digest = artefact.digest.as_deref().unwrap_or("no digest");
    let from = match &artefact.mirror {
        Some(mirror) => mirror.clone(),
        None => {
            let registry = artefact.artefact.split('/').next().unwrap_or_default();
            format!("the public registry {registry}")
        }
    };
    let (kind, name) = (artefact.kind.as_str(), &artefact.artefact);
    format!("the {kind} {name} ({digest}) from {from}")
}
