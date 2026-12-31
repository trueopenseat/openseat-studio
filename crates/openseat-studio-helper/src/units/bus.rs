//! The calls to the system manager over D-Bus.
//!
//! Adapted from the Hub, `crates/openseat-helper/src/systemd.rs` at
//! 4689afc401cec0114899cb0c1bb891bb3dc08c6b: the calls, the reading of the
//! properties and the reading of a state.

use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::launcher::ObjectStatus;
use std::collections::HashMap;
use tokio::sync::Mutex;
use zbus::zvariant::{DynamicType, OwnedObjectPath, OwnedValue, Value};

const DESTINATION: &str = "org.freedesktop.systemd1";
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const UNIT: &str = "org.freedesktop.systemd1.Unit";
const SERVICE: &str = "org.freedesktop.systemd1.Service";
const SLICE: &str = "org.freedesktop.systemd1.Slice";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// One property of a transient unit.
pub type Property = (&'static str, Value<'static>);

/// Why a call was not carried out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// systemd has no unit of the name.
    NoUnit,
    /// It has one already.
    Exists,
    /// It said no, in its own words, for the log and the operator.
    Refused(String),
    /// Nobody answered.
    Unreachable(String),
}

impl Refusal {
    /// The error of an operation that rests on the call.
    pub fn into_error(self, code: ErrorCode) -> Error {
        match self {
            Self::Unreachable(why) => {
                tracing::error!(why, "systemd does not answer");
                Error::new(
                    ErrorCode::LauncherUnavailable,
                    "The service manager of the host does not answer.",
                )
            }
            Self::NoUnit => Error::new(code, "The service manager does not know the unit."),
            Self::Exists => Error::new(code, "A unit of this name exists already."),
            Self::Refused(why) => {
                tracing::warn!(why, "systemd refused a call");
                Error::new(code, "The service manager refused the call.").with("systemd", why)
            }
        }
    }
}

pub type Answer<T> = std::result::Result<T, Refusal>;

/// The row of a listing: name, description, load state, active state, sub
/// state, followed unit, object path, job id, job type, job path.
type Row = (
    String,
    String,
    String,
    String,
    String,
    String,
    OwnedObjectPath,
    u32,
    String,
    OwnedObjectPath,
);

/// The connection, made at the first call and again after it broke.
#[derive(Default)]
pub struct Bus(Mutex<Option<zbus::Connection>>);

impl Bus {
    async fn connection(&self) -> Answer<zbus::Connection> {
        let mut held = self.0.lock().await;
        if let Some(open) = &*held {
            return Ok(open.clone());
        }
        let open = zbus::Connection::system()
            .await
            .map_err(|e| Refusal::Unreachable(e.to_string()))?;
        *held = Some(open.clone());
        Ok(open)
    }

    async fn send<B>(
        &self,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
    ) -> Answer<zbus::Message>
    where
        B: zbus::export::serde::Serialize + DynamicType + Sync,
    {
        let sent = self
            .connection()
            .await?
            .call_method(Some(DESTINATION), path, Some(interface), method, body)
            .await;
        match sent {
            Ok(message) => Ok(message),
            Err(zbus::Error::MethodError(name, detail, _)) => Err(refusal(name.as_str(), detail)),
            Err(e) => {
                *self.0.lock().await = None;
                Err(Refusal::Unreachable(format!("{method}: {e}")))
            }
        }
    }

    async fn call<B>(&self, method: &str, body: &B) -> Answer<zbus::Message>
    where
        B: zbus::export::serde::Serialize + DynamicType + Sync,
    {
        self.send(MANAGER_PATH, MANAGER, method, body).await
    }

    /// The version of the running systemd, such as `255.4-1ubuntu8`.
    pub async fn version(&self) -> Answer<String> {
        let reply = self
            .send(MANAGER_PATH, PROPERTIES, "Get", &(MANAGER, "Version"))
            .await?;
        let body = reply.body();
        let value: OwnedValue = body.deserialize().map_err(unreadable)?;
        match &*value {
            Value::Str(text) => Ok(text.to_string()),
            _ => Err(Refusal::Refused("it gave no version".into())),
        }
    }

    /// Queues the start of a transient unit.
    pub async fn start(&self, unit: &str, properties: &[Property]) -> Answer<()> {
        let auxiliary: Vec<(&str, Vec<(&str, Value<'_>)>)> = Vec::new();
        // `fail`: never replaces a job of a unit with the name.
        self.call("StartTransientUnit", &(unit, "fail", properties, auxiliary))
            .await
            .map(drop)
    }

    /// Changes properties of a unit for as long as it is there.
    pub async fn set(&self, unit: &str, properties: &[Property]) -> Answer<()> {
        const RUNTIME: bool = true;
        self.call("SetUnitProperties", &(unit, RUNTIME, properties))
            .await
            .map(drop)
    }

    /// Queues the stop of a unit.
    pub async fn stop(&self, unit: &str) -> Answer<()> {
        self.call("StopUnit", &(unit, "replace")).await.map(drop)
    }

    /// Kills every process of a unit.
    pub async fn kill(&self, unit: &str) -> Answer<()> {
        const SIGKILL: i32 = 9;
        self.call("KillUnit", &(unit, "all", SIGKILL))
            .await
            .map(drop)
    }

    /// Forgets that a unit failed, so that systemd drops it.
    pub async fn reset(&self, unit: &str) -> Answer<()> {
        self.call("ResetFailedUnit", &(unit,)).await.map(drop)
    }

    /// Whether polkit lets a process of an account do something without a
    /// question.
    pub async fn is_allowed(&self, action: &str, pid: u32, uid: u32) -> Answer<bool> {
        const POLKIT: &str = "org.freedesktop.PolicyKit1";
        let subject: HashMap<&str, Value<'_>> = HashMap::from([
            ("pid", pid.into()),
            // Zero has polkit read it.
            ("start-time", 0_u64.into()),
            ("uid", uid.cast_signed().into()),
        ]);
        let details: HashMap<&str, &str> = HashMap::new();
        // Without the flag nobody is asked for a password.
        let body = (("unix-process", subject), action, details, 0_u32, "");
        let sent = self
            .connection()
            .await?
            .call_method(
                Some(POLKIT),
                "/org/freedesktop/PolicyKit1/Authority",
                Some("org.freedesktop.PolicyKit1.Authority"),
                "CheckAuthorization",
                &body,
            )
            .await;
        match sent {
            Ok(message) => {
                type Said = (bool, bool, HashMap<String, String>);
                let said: Said = message.body().deserialize().map_err(unreadable)?;
                Ok(said.0)
            }
            Err(e) => Err(Refusal::Refused(e.to_string())),
        }
    }

    /// One unit, or `None` where systemd does not know it.
    pub async fn unit(&self, unit: &str) -> Answer<Option<Unit>> {
        let reply = match self.call("GetUnit", &(unit,)).await {
            Ok(reply) => reply,
            Err(Refusal::NoUnit) => return Ok(None),
            Err(e) => return Err(e),
        };
        let path: OwnedObjectPath = reply.body().deserialize().map_err(unreadable)?;
        match self.read(&path).await {
            // It went between the two questions.
            Err(Refusal::NoUnit) => Ok(None),
            read => read.map(Some),
        }
    }

    /// The controllers that a slice keeps from everything below it. systemd
    /// reads the files of a slice that nothing uses now.
    pub async fn disabled_controllers(&self, slice: &str) -> Answer<Vec<String>> {
        let path: OwnedObjectPath = self
            .call("LoadUnit", &(slice,))
            .await?
            .body()
            .deserialize()
            .map_err(unreadable)?;
        let property = (SLICE, "DisableControllers");
        let reply = self
            .send(path.as_str(), PROPERTIES, "Get", &property)
            .await?;
        let value: OwnedValue = reply.body().deserialize().map_err(unreadable)?;
        value
            .try_into()
            .map_err(|e: zbus::zvariant::Error| unreadable(e.into()))
    }

    async fn read(&self, path: &OwnedObjectPath) -> Answer<Unit> {
        let mut all = HashMap::new();
        for interface in [UNIT, SERVICE] {
            let reply = self
                .send(path.as_str(), PROPERTIES, "GetAll", &(interface,))
                .await?;
            let body = reply.body();
            all.extend(
                body.deserialize::<HashMap<String, OwnedValue>>()
                    .map_err(unreadable)?,
            );
        }
        let unit = Unit(all);
        // Asking for the object of a unit that is gone gives an empty one.
        if unit.text("LoadState") == "not-found" {
            return Err(Refusal::NoUnit);
        }
        Ok(unit)
    }

    /// The names of the units that match a pattern, in every state.
    pub async fn names(&self, pattern: &str) -> Answer<Vec<String>> {
        let none: [&str; 0] = [];
        let reply = self
            .call("ListUnitsByPatterns", &(&none[..], &[pattern][..]))
            .await?;
        let rows: Vec<Row> = reply.body().deserialize().map_err(unreadable)?;
        Ok(rows.into_iter().map(|row| row.0).collect())
    }
}

fn unreadable(e: zbus::Error) -> Refusal {
    Refusal::Refused(format!("its answer cannot be read: {e}"))
}

fn refusal(name: &str, detail: Option<String>) -> Refusal {
    match name {
        "org.freedesktop.systemd1.NoSuchUnit" | "org.freedesktop.DBus.Error.UnknownObject" => {
            Refusal::NoUnit
        }
        "org.freedesktop.systemd1.UnitExists" => Refusal::Exists,
        "org.freedesktop.DBus.Error.ServiceUnknown"
        | "org.freedesktop.DBus.Error.NoReply"
        | "org.freedesktop.DBus.Error.Disconnected"
        | "org.freedesktop.DBus.Error.Timeout" => {
            Refusal::Unreachable(detail.unwrap_or_else(|| name.into()))
        }
        _ => Refusal::Refused(detail.unwrap_or_else(|| name.into())),
    }
}

/// Where a unit stands in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Queued, or being set up: the program does not run yet.
    Starting,
    /// Something of it runs, or may.
    Live,
    /// Nothing of it runs.
    Ended,
}

/// The properties of one unit.
#[derive(Debug, Default)]
pub struct Unit(pub HashMap<String, OwnedValue>);

impl Unit {
    fn get(&self, name: &str) -> Option<&Value<'static>> {
        self.0.get(name).map(|v| &**v)
    }

    pub fn text(&self, name: &str) -> &str {
        match self.get(name) {
            Some(Value::Str(text)) => text.as_str(),
            _ => "",
        }
    }

    pub fn number(&self, name: &str) -> Option<u64> {
        match self.get(name) {
            Some(Value::U64(n)) => Some(*n),
            _ => None,
        }
    }

    pub fn flag(&self, name: &str) -> Option<bool> {
        match self.get(name) {
            Some(Value::Bool(b)) => Some(*b),
            _ => None,
        }
    }

    fn signed(&self, name: &str) -> i32 {
        match self.get(name) {
            Some(Value::I32(n)) => *n,
            _ => 0,
        }
    }

    fn array(&self, name: &str) -> &[Value<'static>] {
        match self.get(name) {
            Some(Value::Array(items)) => items.inner(),
            _ => &[],
        }
    }

    /// A list of text.
    pub fn texts(&self, name: &str) -> Vec<&str> {
        let texts = self.array(name).iter().filter_map(|v| match v {
            Value::Str(text) => Some(text.as_str()),
            _ => None,
        });
        texts.collect()
    }

    /// A list of bytes, read as text.
    pub fn byte_texts(&self, name: &str) -> Vec<String> {
        let texts = self.array(name).iter().filter_map(|v| match v {
            Value::Array(bytes) => text_of(bytes.inner()),
            _ => None,
        });
        texts.collect()
    }

    /// The program that the unit runs.
    pub fn program(&self) -> &str {
        match self.array("ExecStart") {
            [Value::Structure(command)] => match command.fields().first() {
                Some(Value::Str(path)) => path.as_str(),
                _ => "",
            },
            _ => "",
        }
    }

    /// The id of this start of the unit, in hexadecimal digits.
    pub fn invocation(&self) -> Option<String> {
        use std::fmt::Write;
        let bytes = self.array("InvocationID").iter().map(|v| match v {
            Value::U8(b) => Some(*b),
            _ => None,
        });
        let bytes: Vec<u8> = bytes.collect::<Option<_>>()?;
        (bytes.len() == 16).then(|| {
            bytes.iter().fold(String::new(), |mut text, b| {
                let _ = write!(text, "{b:02x}");
                text
            })
        })
    }

    pub fn main_pid(&self) -> Option<u32> {
        match self.get("MainPID") {
            Some(Value::U32(pid)) if *pid != 0 => Some(*pid),
            _ => None,
        }
    }

    /// A realtime stamp, or `None` where it never happened.
    pub fn time(&self, name: &str) -> Option<Timestamp> {
        let micros = self.number(name).filter(|n| *n != 0)?;
        i64::try_from(micros / 1000)
            .ok()
            .map(Timestamp::from_millis)
    }

    /// `StartTransientUnit` only queues a start. Until systemd runs the job
    /// the unit is `inactive`, just as one that has ended; the job tells
    /// them apart.
    pub fn phase(&self) -> Phase {
        let queued = matches!(self.get("Job"), Some(Value::Structure(job))
            if matches!(job.fields().first(), Some(Value::U32(id)) if *id != 0));
        match self.text("ActiveState") {
            "activating" => Phase::Starting,
            "inactive" if queued => Phase::Starting,
            // `RemainAfterExit` keeps a query active after its program.
            "active" if self.text("SubState") == "exited" => Phase::Ended,
            "inactive" | "failed" => Phase::Ended,
            _ => Phase::Live,
        }
    }

    /// The exit code and the signal of the main process, once it ended.
    pub fn ended(&self) -> (Option<i32>, Option<i32>) {
        let status = self.signed("ExecMainStatus");
        match self.signed("ExecMainCode") {
            1 => (Some(status), None),
            2 | 3 => (None, Some(status)),
            _ => (None, None),
        }
    }

    pub fn status(&self) -> ObjectStatus {
        match self.phase() {
            Phase::Starting => ObjectStatus::Creating,
            Phase::Live => match self.time("ActiveEnterTimestamp") {
                Some(since) => ObjectStatus::Running { since },
                None => ObjectStatus::Creating,
            },
            Phase::Ended => {
                let (code, signal) = self.ended();
                let at = self
                    .time("ExecMainExitTimestamp")
                    .or_else(|| self.time("InactiveEnterTimestamp"));
                ObjectStatus::Exited {
                    at: at.unwrap_or(Timestamp::from_millis(0)),
                    code,
                    signal,
                }
            }
        }
    }
}

fn text_of(bytes: &[Value<'_>]) -> Option<String> {
    let bytes = bytes.iter().map(|v| match v {
        Value::U8(b) => Some(*b),
        _ => None,
    });
    String::from_utf8(bytes.collect::<Option<_>>()?).ok()
}

/// What an exit status of systemd itself says about the step at which a unit
/// failed before its program ran.
pub fn setup_failure(status: i32) -> Option<String> {
    (200..=243).contains(&status).then(|| match status {
        200 => "its working directory cannot be used".into(),
        203 => "its program cannot be run".into(),
        216 => "its group cannot be used".into(),
        217 => "its user cannot be used".into(),
        225 => "its network namespace cannot be made".into(),
        n => format!("the step with the status {n} failed"),
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use zbus::zvariant::Array;

    /// A unit with these properties.
    pub fn unit(properties: &[(&str, Value<'static>)]) -> Unit {
        let owned = |v: &Value<'static>| OwnedValue::try_from(v.try_clone().unwrap()).unwrap();
        Unit(
            properties
                .iter()
                .map(|(name, v)| ((*name).to_owned(), owned(v)))
                .collect(),
        )
    }

    fn job(id: u32) -> Value<'static> {
        let path = OwnedObjectPath::try_from("/").unwrap().into_inner();
        Value::new((id, path))
    }

    #[test]
    fn a_queued_unit_is_starting_and_no_ended_one() {
        let state = |active: &'static str, sub: &'static str, id| {
            unit(&[
                ("ActiveState", active.into()),
                ("SubState", sub.into()),
                ("Job", job(id)),
            ])
            .phase()
        };
        assert_eq!(state("inactive", "dead", 7), Phase::Starting);
        assert_eq!(state("inactive", "dead", 0), Phase::Ended);
        assert_eq!(state("activating", "start", 7), Phase::Starting);
        assert_eq!(state("active", "running", 0), Phase::Live);
        assert_eq!(state("active", "exited", 0), Phase::Ended);
        assert_eq!(state("deactivating", "stop-sigterm", 7), Phase::Live);
        assert_eq!(state("failed", "failed", 0), Phase::Ended);
    }

    #[test]
    fn an_end_has_a_code_or_a_signal() {
        let ended = |code: i32, status: i32| {
            unit(&[
                ("ActiveState", "failed".into()),
                ("ExecMainCode", code.into()),
                ("ExecMainStatus", status.into()),
                ("ExecMainExitTimestamp", 5_000_999_u64.into()),
            ])
            .status()
        };
        let at = Timestamp::from_millis(5000);
        let exited = |code, signal| ObjectStatus::Exited { at, code, signal };
        assert_eq!(ended(1, 3), exited(Some(3), None));
        assert_eq!(ended(2, 9), exited(None, Some(9)));
        assert_eq!(ended(0, 0), exited(None, None));
    }

    #[test]
    fn the_invocation_is_a_nonce_only_in_full() {
        let id = |bytes: Vec<u8>| unit(&[("InvocationID", Array::from(bytes).into())]).invocation();
        assert_eq!(id(vec![0xab; 16]), Some("ab".repeat(16)));
        assert_eq!(id(vec![]), None);
        assert_eq!(unit(&[]).invocation(), None);
    }
}
