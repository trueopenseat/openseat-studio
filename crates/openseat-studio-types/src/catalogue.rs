//! Presets, resource profiles, the ceiling of profiles and the principals
//! that a preset is offered to (PRST-01 to PRST-03).

use crate::error::{Error, ErrorCode, Result};
use crate::units::{Cpu, Duration, Size};
use serde::{Deserialize, Serialize};

/// The limits of a session. An absent limit means unlimited.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceProfile {
    /// The name.
    pub name: String,
    /// Processor time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<Cpu>,
    /// Memory. Swap is 0 where it is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<Size>,
    /// Processes and threads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes: Option<u32>,
}

/// The least process limit with which a product can start.
pub const MIN_PROCESSES: u32 = 16;

impl ResourceProfile {
    /// Whether the profile limits anything.
    #[must_use]
    pub const fn sets_a_limit(&self) -> bool {
        self.cpu.is_some() || self.memory.is_some() || self.processes.is_some()
    }

    /// Where the kernel begins to reclaim memory: nine tenths of the limit.
    #[must_use]
    pub fn memory_high(&self) -> Option<Size> {
        self.memory
            .map(|m| Size::bytes(m.get() / 10 * 9 + m.get() % 10 * 9 / 10))
    }
}

/// The most that a profile may state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    /// Processor time.
    pub max_cpu: Option<Cpu>,
    /// Memory.
    pub max_memory: Option<Size>,
    /// Processes.
    pub max_processes: Option<u32>,
}

impl Limits {
    /// The fields of a profile that go above the ceiling. A profile that
    /// leaves a field out asks for no limit, which is above every ceiling.
    #[must_use]
    pub fn exceeded(&self, profile: &ResourceProfile) -> Vec<&'static str> {
        fn above<T: PartialOrd>(value: Option<T>, max: Option<T>) -> bool {
            match (value, max) {
                (_, None) => false,
                (None, Some(_)) => true,
                (Some(value), Some(max)) => value > max,
            }
        }
        [
            ("cpu", above(profile.cpu, self.max_cpu)),
            ("memory", above(profile.memory, self.max_memory)),
            ("processes", above(profile.processes, self.max_processes)),
        ]
        .into_iter()
        .filter_map(|(name, over)| over.then_some(name))
        .collect()
    }
}

/// Someone that a preset is offered to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Principal {
    /// One user, by sign-in name.
    User(String),
    /// The members of a group of the sign-in.
    Group(String),
    /// The administrators.
    Administrators,
    /// Every user.
    Users,
}

impl Principal {
    /// Reads `user:<name>`, `group:<name>`, `role:administrator` or
    /// `role:user`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.split_once(':')? {
            ("role", "administrator") => Some(Self::Administrators),
            ("role", "user") => Some(Self::Users),
            ("user", name) if !name.trim().is_empty() => Some(Self::User(name.to_owned())),
            ("group", name) if !name.trim().is_empty() => Some(Self::Group(name.to_owned())),
            _ => None,
        }
    }

    /// Whether the entry means this person.
    #[must_use]
    pub fn admits(&self, name: &str, groups: &[String], administrator: bool) -> bool {
        match self {
            Self::User(user) => user == name,
            Self::Group(group) => groups.contains(group),
            Self::Administrators => administrator,
            Self::Users => true,
        }
    }
}

/// A starting point that the operator offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preset {
    /// The name.
    pub name: String,
    /// The name that a person reads.
    pub title: String,
    /// An image, or the name of a host profile.
    pub base: String,
    /// The session types that it offers.
    pub session_types: Vec<String>,
    /// The resource profiles that it offers.
    pub resource_profiles: Vec<String>,
    /// Who may use it. Empty means everyone.
    pub principals: Vec<Principal>,
    /// The type of a start that names none.
    pub default_session_type: Option<String>,
    /// The profile of a start that names none.
    pub default_resource_profile: Option<String>,
    /// Its idle limit. Nothing acts on it before stage 2.
    pub idle_timeout: Option<Duration>,
    /// Its limit of a lifetime. Nothing acts on it before stage 2.
    pub max_lifetime: Option<Duration>,
}

impl Preset {
    /// Whether the preset is offered to a person. Entries only add; none
    /// takes away, and an administrator is no exception.
    #[must_use]
    pub fn admits(&self, name: &str, groups: &[String], administrator: bool) -> bool {
        self.principals.is_empty()
            || self
                .principals
                .iter()
                .any(|p| p.admits(name, groups, administrator))
    }

    /// The type of a start: the one it names, else the default, else the
    /// only one offered.
    pub fn session_type<'a>(&'a self, asked: Option<&'a str>) -> Result<&'a str> {
        self.choose(
            "session_type",
            asked,
            self.default_session_type.as_deref(),
            &self.session_types,
        )
    }

    /// The profile of a start, by the same rule.
    pub fn resource_profile<'a>(&'a self, asked: Option<&'a str>) -> Result<&'a str> {
        self.choose(
            "resource_profile",
            asked,
            self.default_resource_profile.as_deref(),
            &self.resource_profiles,
        )
    }

    /// The first offered entry is no default that the operator stated.
    fn choose<'a>(
        &self,
        member: &str,
        asked: Option<&'a str>,
        default: Option<&'a str>,
        offered: &'a [String],
    ) -> Result<&'a str> {
        asked
            .or(default)
            .or(match offered {
                [one] => Some(one),
                _ => None,
            })
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::RequestInvalid,
                    format!(
                        "The preset {} has no default, so the start has to name a {member}.",
                        self.name
                    ),
                )
                .with("member", member)
                .with("preset", self.name.as_str())
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preset(types: &[&str]) -> Preset {
        Preset {
            name: "python".into(),
            title: "Python".into(),
            base: "host".into(),
            session_types: types.iter().map(|t| (*t).to_owned()).collect(),
            resource_profiles: vec!["small".into()],
            principals: vec![],
            default_session_type: None,
            default_resource_profile: None,
            idle_timeout: None,
            max_lifetime: None,
        }
    }

    #[test]
    fn a_single_offer_is_its_own_default() {
        assert_eq!(
            preset(&["terminal"]).session_type(None).unwrap(),
            "terminal"
        );
        let two = preset(&["terminal", "code-server"]);
        assert_eq!(
            two.session_type(None).unwrap_err().code,
            ErrorCode::RequestInvalid
        );
        assert_eq!(
            two.session_type(Some("code-server")).unwrap(),
            "code-server"
        );
    }

    /// AT-ENVR-01: principals are a union, with no special case.
    #[test]
    fn principals_only_add() {
        let mut p = preset(&["terminal"]);
        assert!(p.admits("ada", &[], false));
        p.principals = vec![
            Principal::User("ada".into()),
            Principal::Group("lab".into()),
        ];
        assert!(p.admits("ada", &[], false));
        assert!(p.admits("bob", &["lab".into()], false));
        assert!(!p.admits("eve", &[], true));
        p.principals = vec![Principal::Administrators];
        assert!(p.admits("eve", &[], true) && !p.admits("ada", &[], false));
        for bad in ["ada", "user:", "role:auditor", "group: ", "team:x"] {
            assert_eq!(Principal::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_unlimited_profile_is_above_a_ceiling() {
        let limits = Limits {
            max_cpu: Cpu::parse("4"),
            ..Limits::default()
        };
        let mut profile = ResourceProfile {
            name: "x".into(),
            ..Default::default()
        };
        assert_eq!(limits.exceeded(&profile), ["cpu"]);
        profile.cpu = Cpu::parse("4");
        assert!(limits.exceeded(&profile).is_empty());
        profile.cpu = Cpu::parse("4.001");
        assert_eq!(limits.exceeded(&profile), ["cpu"]);
    }

    #[test]
    fn reclaim_begins_at_nine_tenths() {
        let profile = ResourceProfile {
            memory: Some(Size::bytes(1005)),
            ..Default::default()
        };
        assert_eq!(profile.memory_high().unwrap().get(), 904);
        assert!(profile.sets_a_limit());
    }

    const FILE: &str = r#"
[server]
host = "studio.example.org"
[content]
domain = "sessions.example.net"
[session_types]
enabled = ["terminal"]
[[profiles]]
name = "large"
cpu = "2"
memory = "4GiB"
processes = 256
[[presets]]
name = "team"
base = "team-host"
session_types = ["terminal"]
resource_profiles = ["large"]
"#;

    /// The codes and messages of a file with one change.
    fn faults(from: &str, to: &str) -> Vec<(ErrorCode, String)> {
        assert!(FILE.contains(from), "{from}");
        match crate::config::Config::parse(&FILE.replacen(from, to, 1)) {
            Ok(_) => vec![],
            Err(errors) => errors.into_iter().map(|e| (e.code, e.message)).collect(),
        }
    }

    /// AT-ENVR-01-2: a preset with a fault refuses the file, and the message
    /// names the key.
    #[test]
    fn a_faulty_preset_refuses_the_file() {
        use ErrorCode::{ConfigBadValue, ConfigMissingKey, ConfigUnknownKey};
        assert_eq!(faults("", ""), []);
        let base = "base = \"team-host\"";
        let types = "session_types = [\"terminal\"]";
        let profiles = "resource_profiles = [\"large\"]";
        let second =
            format!("{profiles}\n[[presets]]\nname = \"team\"\n{base}\n{types}\n{profiles}");
        let with = |more: &str| format!("{base}\n{more}");
        for (from, to, code, key) in [
            (base, with("colour = \"red\""), ConfigUnknownKey, "colour"),
            (base, String::new(), ConfigMissingKey, "base"),
            (profiles, second, ConfigBadValue, "name"),
            (
                types,
                "session_types = []".into(),
                ConfigBadValue,
                "session_types",
            ),
            (
                profiles,
                "resource_profiles = []".into(),
                ConfigBadValue,
                "resource_profiles",
            ),
            (
                types,
                "session_types = [\"rstudio\"]".into(),
                ConfigBadValue,
                "session_types",
            ),
            (
                profiles,
                "resource_profiles = [\"huge\"]".into(),
                ConfigBadValue,
                "resource_profiles",
            ),
            (
                base,
                with("default_session_type = \"code-server\""),
                ConfigBadValue,
                "default_session_type",
            ),
            (
                base,
                with("principals = [\"team:x\"]"),
                ConfigBadValue,
                "principals",
            ),
            (
                base,
                with("idle_timeout = \"0s\""),
                ConfigBadValue,
                "idle_timeout",
            ),
        ] {
            let found = faults(from, &to);
            assert_eq!(found.len(), 1, "{to}: {found:?}");
            assert_eq!(found[0].0, code, "{to}");
            assert!(
                found[0].1.contains(key) && found[0].1.contains("presets"),
                "{}",
                found[0].1
            );
        }
    }

    /// AT-ENVR-01-4: a ceiling refuses and never cuts, and a limit that does
    /// not exist is no key.
    #[test]
    fn a_faulty_profile_refuses_the_file() {
        use ErrorCode::{ConfigBadValue, ConfigUnknownKey};
        let cpu = "cpu = \"2\"";
        for (from, to, code) in [
            (cpu, "", None),
            (cpu, "cpu = \"2\"\n[limits]\nmax_cpu = \"2\"", None),
            (cpu, "cpu = \"2\"\nio = \"1\"", Some(ConfigUnknownKey)),
            (cpu, "cpu = \"2\"\ncpuset = \"0\"", Some(ConfigUnknownKey)),
            (
                cpu,
                "cpu = \"2\"\nnetwork = \"none\"",
                Some(ConfigUnknownKey),
            ),
            ("processes = 256", "processes = 15", Some(ConfigBadValue)),
            ("\"4GiB\"", "\"4GB\"", Some(ConfigBadValue)),
        ] {
            // A table of its own ends the entry, so it goes to the front.
            let found = match to.split_once("[limits]") {
                Some((_, limits)) => faults(
                    "[session_types]",
                    &format!("[limits]{limits}\n[session_types]"),
                ),
                None => faults(from, to),
            };
            assert_eq!(found.first().map(|f| f.0), code, "{to}: {found:?}");
        }
        for limit in [
            "max_cpu = \"1.5\"",
            "max_memory = \"3GiB\"",
            "max_processes = 255",
        ] {
            let found = faults(
                "[session_types]",
                &format!("[limits]\n{limit}\n[session_types]"),
            );
            assert_eq!(found.len(), 1, "{limit}");
            assert_eq!(found[0].0, ConfigBadValue);
            assert!(found[0].1.contains("limits.max_"), "{}", found[0].1);
        }
        let found = faults(
            "[session_types]",
            "[limits]\nmax_processes = 100\n[[profiles]]\nname = \"any\"\n[session_types]",
        );
        assert_eq!(
            found.len(),
            2,
            "an absent limit is above the ceiling: {found:?}"
        );
    }

    /// AT-TYPE-06-4 and AT-TYPE-08-6: a name that nothing has and an entry
    /// that is not whole refuse the file.
    #[test]
    fn nothing_is_dropped_from_a_list_in_silence() {
        let found = faults("enabled = [\"terminal\"]", "enabled = [\"terminl\"]");
        assert_eq!(found[0].0, ErrorCode::ConfigBadValue);
        assert!(found[0].1.contains("terminl"));
        assert_eq!(faults("enabled = [\"terminal\"]", "enabled = []"), []);
        let good = "a.b@1.0.0;licence_checked=true";
        let list = |entries: &str| {
            faults(
                "[session_types]",
                &format!("[extensions]\nallow_list = [{entries}]\n[session_types]"),
            )
        };
        assert_eq!(list(&format!("\"{good}\"")), []);
        for bad in [
            "a.b;licence_checked=true".to_owned(),
            "a.b@^1.0.0;licence_checked=true".into(),
            "a.b@1.x;licence_checked=true".into(),
            "a.b@1.0.0".into(),
            "a.b@1.0.0;licence_checked=false".into(),
            format!("{good}\", \"a.b@2.0.0;licence_checked=true"),
            format!("{good}\", \"A.B@1.0.0;licence_checked=true"),
        ] {
            let found = list(&format!("\"{bad}\""));
            assert_eq!(found.len(), 1, "{bad}");
            assert_eq!(found[0].0, ErrorCode::ConfigBadValue, "{bad}");
            assert!(found[0].1.to_lowercase().contains("a.b"), "{}", found[0].1);
        }
    }
}
