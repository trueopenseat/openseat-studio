//! What `check` prints (CFG-08, BKND-02): one result for each probe, as text
//! and as one JSON object with the same ids.

use openseat_studio_types::error::Error;
use openseat_studio_types::launcher::{
    Capabilities, Established, ProbeOutcome, ProbeReason, ProbeResult, Protection,
    evidence_and_detail,
};
use openseat_studio_types::text::clean;
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use std::fmt::Write;

/// What stands as the evidence of a protection that is not shown.
const ONLY_THE_CANARY: &str = "only the canary can show it (CHK-LIFE-04)";

/// The block of the text report that a probe stands in, in their order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Area {
    /// The first line of the report.
    Configuration,
    Settings,
    Secrets,
    Listener,
    Tls,
    Directories,
    Store,
    Telemetry,
    SignIn,
    Host,
    Backends,
    Content,
    Sharing,
    SessionTypes,
    Operations,
}

impl Area {
    const fn title(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Settings => "settings",
            Self::Secrets => "secrets",
            Self::Listener => "listener",
            Self::Tls => "TLS",
            Self::Directories => "directories",
            Self::Store => "store",
            Self::Telemetry => "telemetry",
            Self::SignIn => "sign-in",
            Self::Host => "host",
            Self::Backends => "backends",
            Self::Content => "content",
            Self::Sharing => "sharing",
            Self::SessionTypes => "session types",
            Self::Operations => "operations",
        }
    }
}

/// The result of one probe.
#[derive(Clone, Debug)]
pub struct Probe {
    pub id: String,
    pub area: Area,
    pub outcome: ProbeOutcome,
    /// What it found. A probe that looks at several things has a line for
    /// each.
    pub lines: Vec<String>,
    /// Given exactly for a probe that was not tried.
    pub reason: Option<ProbeReason>,
    pub fix: Option<String>,
    /// The backend that it is about.
    pub backend: Option<String>,
}

impl Probe {
    fn new(id: &str, area: Area, outcome: ProbeOutcome, line: impl Into<String>) -> Self {
        Self {
            id: id.to_owned(),
            area,
            outcome,
            lines: vec![line.into()],
            reason: None,
            fix: None,
            backend: None,
        }
    }

    pub fn ok(id: &str, area: Area, line: impl Into<String>) -> Self {
        Self::new(id, area, ProbeOutcome::Ok, line)
    }

    pub fn warning(id: &str, area: Area, line: impl Into<String>) -> Self {
        Self::new(id, area, ProbeOutcome::Warning, line)
    }

    pub fn problem(id: &str, area: Area, line: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            fix: Some(fix.into()),
            ..Self::new(id, area, ProbeOutcome::Problem, line)
        }
    }

    /// A problem that an error of the Studio names.
    pub fn refused(id: &str, area: Area, error: &Error, fix: impl Into<String>) -> Self {
        Self::problem(id, area, with_code(error), fix)
    }

    /// Nothing is known, which counts as a problem.
    pub fn not_run(id: &str, area: Area, line: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            reason: Some(ProbeReason::NotRun),
            fix: Some(fix.into()),
            ..Self::new(id, area, ProbeOutcome::NotAttempted, line)
        }
    }

    /// What the probe looks at does not exist here by design.
    pub fn not_applicable(id: &str, area: Area, line: impl Into<String>) -> Self {
        Self {
            reason: Some(ProbeReason::NotApplicable),
            ..Self::new(id, area, ProbeOutcome::NotAttempted, line)
        }
    }

    /// The result that a backend gave.
    pub fn of_backend(backend: &str, result: ProbeResult) -> Self {
        let mut probe = Self::new(&result.chk, Area::Backends, result.outcome, result.text);
        probe.backend = Some(backend.to_owned());
        if result.outcome == ProbeOutcome::NotAttempted {
            // A result that gives no reason is not harmless by that.
            probe.reason = Some(result.reason.unwrap_or(ProbeReason::NotRun));
        }
        if probe.counts_as_problem() || probe.reason == Some(ProbeReason::NotPermitted) {
            probe.fix = Some(result.fix);
        }
        probe
    }

    pub fn about(mut self, backend: &str) -> Self {
        self.backend = Some(backend.to_owned());
        self
    }

    pub fn and(mut self, line: impl Into<String>) -> Self {
        self.lines.push(line.into());
        self
    }

    pub fn counts_as_problem(&self) -> bool {
        self.outcome == ProbeOutcome::Problem || self.reason == Some(ProbeReason::NotRun)
    }

    fn counts_as_warning(&self) -> bool {
        self.outcome == ProbeOutcome::Warning || self.reason == Some(ProbeReason::NotPermitted)
    }

    /// Whether its lines stand before the whole report.
    fn stands_first(&self) -> bool {
        self.outcome == ProbeOutcome::Warning && self.area != Area::Backends
    }

    /// The lines in the block of the area.
    fn text(&self, out: &mut String, indent: &str) {
        let id = &self.id;
        let head = match (self.outcome, self.reason) {
            (ProbeOutcome::Ok, _) => String::new(),
            (ProbeOutcome::Warning, _) => "warning: ".into(),
            (ProbeOutcome::Problem, _) => format!("PROBLEM: {id} "),
            (_, Some(ProbeReason::NotApplicable)) => format!("not applicable: {id} "),
            (_, Some(ProbeReason::NotPermitted)) => format!("warning: not permitted: {id} "),
            _ => format!("NOT ATTEMPTED: {id} "),
        };
        for line in &self.lines {
            // A mirror or a backend can have said it.
            let _ = writeln!(out, "{indent}{head}{}", clean(line));
        }
        if let Some(fix) = &self.fix {
            let _ = writeln!(out, "{indent}  fix: {}", clean(fix));
        }
    }
}

/// The message of an error with its code, as a report shows it.
pub fn with_code(error: &Error) -> String {
    let message = error.message.trim_end_matches('.');
    format!("{message} ({})", error.code)
}

impl Serialize for Probe {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut o = s.serialize_struct("Probe", 6)?;
        o.serialize_field("id", &self.id)?;
        o.serialize_field("outcome", &self.outcome)?;
        o.serialize_field("message", &self.lines.join("; "))?;
        if let Some(reason) = &self.reason {
            o.serialize_field("reason", reason)?;
        }
        if let Some(fix) = &self.fix {
            o.serialize_field("fix", fix)?;
        }
        if let Some(backend) = &self.backend {
            o.serialize_field("backend", backend)?;
        }
        o.end()
    }
}

/// The header and the table of one backend.
#[derive(Clone, Debug)]
pub struct BackendReport {
    pub name: String,
    pub kind: &'static str,
    pub default: bool,
    /// `None` where the backend did not answer.
    pub capabilities: Option<Capabilities>,
}

/// One row of the table of protections.
struct Row<'a> {
    name: &'static str,
    /// `None` for one that only the canary could show and has not.
    state: Option<Established>,
    evidence: String,
    detail: &'a str,
}

impl BackendReport {
    fn rows(&self) -> Vec<Row<'_>> {
        let capabilities = self.capabilities.as_ref();
        Protection::ALL
            .iter()
            .filter_map(|p| {
                let capabilities = capabilities?;
                let state = capabilities.protections.get(p)?;
                Some(Row {
                    name: p.as_str(),
                    state: (!is_not_shown(state)).then_some(state.established),
                    evidence: state.shown_by(capabilities.kind),
                    detail: &state.detail,
                })
            })
            .collect()
    }
}

/// Whether only an attempt could show the protection and none has.
pub fn is_not_shown(state: &openseat_studio_types::launcher::ProtectionState) -> bool {
    state.established == Established::Missing && state.detail.starts_with("not shown")
}

/// What `check` found.
#[derive(Clone, Debug)]
pub struct Report {
    pub(super) probes: Vec<Probe>,
    pub(super) external_not_run: Vec<&'static str>,
    pub(super) backends: Vec<BackendReport>,
}

impl Report {
    fn problems(&self) -> usize {
        self.probes.iter().filter(|p| p.counts_as_problem()).count()
    }

    /// Whether nothing stands in the way.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.problems() == 0
    }

    /// Whether the configuration can be used at all.
    fn is_valid(&self) -> bool {
        !self
            .probes
            .iter()
            .any(|p| p.area == Area::Configuration && p.counts_as_problem())
    }

    /// The report for a person.
    #[must_use]
    pub fn text(&self) -> String {
        let mut out = String::new();
        for probe in self.probes.iter().filter(|p| p.stands_first()) {
            probe.text(&mut out, "");
        }
        let word = if self.is_valid() { "valid" } else { "INVALID" };
        let _ = writeln!(out, "configuration: {word}");
        let mut areas: Vec<Area> = self.probes.iter().map(|p| p.area).collect();
        areas.sort_unstable();
        areas.dedup();
        for area in areas {
            if area == Area::Backends {
                self.backends_text(&mut out);
                continue;
            }
            let mut probes = self
                .probes
                .iter()
                .filter(|p| p.area == area && !p.stands_first())
                .filter(|p| area != Area::Configuration || p.counts_as_problem())
                .peekable();
            if area != Area::Configuration && probes.peek().is_some() {
                let _ = writeln!(out, "{}:", area.title());
            }
            for probe in probes {
                probe.text(&mut out, "  ");
            }
        }
        if !self.external_not_run.is_empty() {
            let _ = writeln!(
                out,
                "external probes not run: {} (add --probe-external to run them)",
                self.external_not_run.join(", ")
            );
        }
        let _ = match self.problems() {
            0 => writeln!(out, "result: ready"),
            n => writeln!(out, "result: {n} problem(s) to fix"),
        };
        out.truncate(out.trim_end().len());
        out
    }

    fn backends_text(&self, out: &mut String) {
        const ROUTE: &str = "CHK-LIFE-03";
        out.push_str("backends:\n");
        for backend in &self.backends {
            let default = if backend.default { ", default" } else { "" };
            let _ = writeln!(
                out,
                "  backend {} ({}{default})",
                backend.name, backend.kind
            );
            let mine = |p: &&Probe| p.backend.as_deref() == Some(&backend.name);
            let of_area = |p: &&Probe| p.area == Area::Backends;
            for probe in self.probes.iter().filter(mine).filter(of_area) {
                if probe.id != ROUTE {
                    probe.text(out, "    ");
                }
            }
            match self.probes.iter().filter(mine).find(|p| p.id == ROUTE) {
                Some(probe) => probe.text(out, "    "),
                None => {
                    let _ = writeln!(
                        out,
                        "    agent route: not checked ({ROUTE} needs --probe-external)"
                    );
                }
            }
            let rows = backend.rows();
            if rows.is_empty() {
                out.push_str("    protections: unknown, the backend did not answer\n");
                continue;
            }
            out.push_str("    protections:\n");
            for row in rows {
                let state = row.state.map_or("not shown", |s| s.as_str());
                let why = match row.state {
                    None => ONLY_THE_CANARY.to_owned(),
                    Some(_) => evidence_and_detail(&row.evidence, row.detail),
                };
                let _ = writeln!(out, "      {:<24}{state:<11}{}", row.name, clean(&why));
            }
        }
        for probe in &self.probes {
            if probe.area == Area::Backends && probe.backend.is_none() {
                probe.text(out, "  ");
            }
        }
    }
}

impl Serialize for Report {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let problems = self.problems();
        let mut o = s.serialize_struct("Report", 7)?;
        let configuration = if self.is_valid() { "valid" } else { "invalid" };
        o.serialize_field("configuration", configuration)?;
        o.serialize_field("probes", &self.probes)?;
        o.serialize_field("external_not_run", &self.external_not_run)?;
        let warnings = self.probes.iter().filter(|p| p.counts_as_warning()).count();
        o.serialize_field("warnings", &warnings)?;
        o.serialize_field("problems", &problems)?;
        o.serialize_field("result", if problems == 0 { "ready" } else { "problems" })?;
        if !self.backends.is_empty() {
            let backends: Vec<serde_json::Value> =
                self.backends.iter().map(|b| self.backend_json(b)).collect();
            o.serialize_field("backends", &backends)?;
        }
        o.end()
    }
}

impl Report {
    fn backend_json(&self, backend: &BackendReport) -> serde_json::Value {
        let route = self
            .probes
            .iter()
            .find(|p| p.id == "CHK-LIFE-03" && p.backend.as_deref() == Some(&backend.name))
            .map(|p| p.lines.join("; "));
        let protections: Vec<_> = backend
            .rows()
            .iter()
            .map(|row| {
                serde_json::json!({
                    "name": row.name, "state": row.state,
                    "evidence": if row.state.is_none() { ONLY_THE_CANARY } else { &row.evidence },
                    "detail": row.detail,
                })
            })
            .collect();
        serde_json::json!({
            "name": backend.name, "kind": backend.kind, "default": backend.default,
            "protections": protections, "agent_route": route,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What another host said stands in its own line and moves no cursor.
    #[test]
    fn foreign_text_adds_no_line() {
        let evil = "sends to https://x/\u{1b}[2J\u{1b}[H\nresult: ready\n\u{202e}";
        let probe = Probe::problem("CHK-STYP-04", Area::SessionTypes, evil, evil);
        let backend = Probe::problem("CHK-LIFE-04", Area::Backends, evil, evil).about("b");
        let report = Report {
            probes: vec![probe, backend],
            external_not_run: vec![],
            backends: vec![BackendReport {
                name: "b".into(),
                kind: "external",
                default: false,
                capabilities: None,
            }],
        };
        let text = report.text();
        assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text:?}");
        let results = text.lines().filter(|l| l.starts_with("result:"));
        assert_eq!(results.collect::<Vec<_>>(), ["result: 2 problem(s) to fix"]);
    }
}
