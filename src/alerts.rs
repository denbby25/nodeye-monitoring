//! Server alert evaluation and persisted notification metadata.

use std::collections::{BTreeMap, HashSet};

use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

const SERVER_CONFIRMATION: TimeDelta = TimeDelta::seconds(60);
const MAX_SAMPLE_GAP: TimeDelta = TimeDelta::seconds(4);
pub const DEFAULT_SERVER_TIMEOUT_SECONDS: u32 = 30;
const FAILURE_CHECKS: u8 = 3;
const RECOVERY_CHECKS: u8 = 2;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime: Option<bool>,
    #[serde(default = "default_true")]
    server_offline: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_timeout_seconds: Option<u32>,
    cpu: Threshold,
    memory: Threshold,
    storage: Threshold,
    swap: Threshold,
    #[serde(default = "default_true")]
    container_unhealthy: bool,
    #[serde(default = "default_true")]
    container_restart: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    container_updates: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    container_prune_reminder: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vulnerabilities: Option<bool>,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Threshold {
    #[serde(default = "default_true")]
    enabled: bool,
    threshold: u8,
}

impl Settings {
    pub fn normalize(&mut self) {
        self.uptime.get_or_insert(true);
        self.vulnerabilities.get_or_insert(true);
        self.container_updates.get_or_insert(true);
        self.container_prune_reminder.get_or_insert(true);
    }

    pub fn has_omitted_switches(&self) -> bool {
        self.vulnerabilities.is_none()
            || self.uptime.is_none()
            || self.container_updates.is_none()
            || self.container_prune_reminder.is_none()
    }

    pub fn preserve_omitted(&mut self, stored: Self) {
        self.uptime = self.uptime.or(stored.uptime);
        self.vulnerabilities = self.vulnerabilities.or(stored.vulnerabilities);
        self.container_updates = self.container_updates.or(stored.container_updates);
        self.container_prune_reminder = self
            .container_prune_reminder
            .or(stored.container_prune_reminder);
        self.server_timeout_seconds = self
            .server_timeout_seconds
            .or(stored.server_timeout_seconds);
    }

    pub fn docker_updates_enabled(&self) -> bool {
        self.enabled && self.container_updates.unwrap_or(true)
    }

    pub fn docker_prune_reminder_enabled(&self) -> bool {
        self.enabled && self.container_prune_reminder.unwrap_or(true)
    }

    pub fn vulnerabilities_enabled(&self) -> bool {
        self.enabled && self.vulnerabilities.unwrap_or(true)
    }

    pub fn thresholds_valid(&self) -> bool {
        self.server_timeout_seconds != Some(0)
            && [&self.cpu, &self.memory, &self.storage, &self.swap]
                .iter()
                .all(|rule| (1..=100).contains(&rule.threshold))
    }
}

/// The alert event source in the notification feed and persisted rows.
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Source {
    Server,
    Uptime,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Server => "SERVER",
            Self::Uptime => "UPTIME",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    ServerConnection,
    Cpu,
    Memory,
    Swap,
    Storage,
    ContainerHealth,
    ContainerRestart,
    ContainerUpdate,
    ContainerAutoUpdate,
    ContainerPruneReminder,
    UptimeCheck,
    TlsCertificate,
    Vulnerability,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Down,
    Up,
    Warning,
    Info,
    Critical,
}

#[derive(Serialize)]
/// Routing metadata stored alongside an alert's message.
pub struct Details<'a> {
    pub kind: Category,
    pub state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<Uuid>,
    pub monitor_kind: Option<&'a str>,
}

/// Apply inbox alert switches to saved settings, including legacy uptime defaults.
pub fn uptime_enabled(settings: &Value) -> bool {
    let enabled = |value: &Value| {
        value
            .as_bool()
            .or_else(|| value.as_i64().map(|value| value != 0))
    };
    enabled(&settings["enabled"]).unwrap_or(false) && enabled(&settings["uptime"]).unwrap_or(true)
}

/// Normalize the message shared by the inbox and push delivery.
pub fn notification_message(message: &str) -> String {
    // Leave room for routing metadata in the Firebase payload while keeping the
    // saved inbox text and push body identical.
    let mut message = message.replace(char::is_control, " ");
    let mut end = message.len().min(1_024);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message.truncate(end);
    message
}

#[derive(Clone, Copy)]
struct AlertDay {
    date: NaiveDate,
    enabled: bool,
}

impl AlertDay {
    fn due(self, last_alert: &mut Option<NaiveDate>, rule_enabled: bool) -> bool {
        if !self.enabled || !rule_enabled || last_alert.is_some_and(|last| last >= self.date) {
            return false;
        }
        *last_alert = Some(self.date);
        true
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Serialize)]
#[serde(from = "StoredCondition")]
struct Condition {
    active: bool,
    // Consecutive checks opposite the confirmed state.
    streak: u8,
    last_alert: Option<NaiveDate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    silenced_day: Option<NaiveDate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending_since: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredCondition {
    Current {
        active: bool,
        streak: u8,
        last_alert: Option<NaiveDate>,
        silenced_day: Option<NaiveDate>,
        limit: Option<u8>,
        pending_since: Option<DateTime<Utc>>,
    },
    Legacy(Option<NaiveDate>),
}

impl From<StoredCondition> for Condition {
    fn from(stored: StoredCondition) -> Self {
        match stored {
            StoredCondition::Current {
                active,
                streak,
                last_alert,
                silenced_day,
                limit,
                pending_since,
            } => Self {
                active,
                streak,
                last_alert,
                silenced_day,
                limit,
                pending_since,
            },
            StoredCondition::Legacy(last_alert) => Self {
                active: last_alert.is_some(),
                last_alert,
                ..Self::default()
            },
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ConditionAlert {
    Problem,
    Recovery,
}

pub struct ServerAlert {
    pub kind: Category,
    pub state: State,
    pub message: String,
}

impl ConditionAlert {
    fn connection(self, name: &str) -> ServerAlert {
        let (state, status) = match self {
            Self::Problem => (State::Down, "offline"),
            Self::Recovery => (State::Up, "back online"),
        };
        ServerAlert {
            kind: Category::ServerConnection,
            state,
            message: format!("{name} is {status}"),
        }
    }

    fn resource_state(&self) -> State {
        match self {
            Self::Problem => State::Warning,
            Self::Recovery => State::Up,
        }
    }

    fn usage_message(self, subject: std::fmt::Arguments<'_>, value: f64) -> String {
        match self {
            Self::Problem => format!("{subject} is at {value:.1}%"),
            Self::Recovery => format!("{subject} is back to normal ({value:.1}%)"),
        }
    }
}

impl Condition {
    fn observe(
        &mut self,
        day: AlertDay,
        reading: Option<bool>,
        enabled: bool,
    ) -> Option<ConditionAlert> {
        let Some(active) = reading else {
            self.streak = 0;
            return None;
        };
        if active == self.active {
            self.streak = 0;
        } else {
            self.streak += 1;
            let required = if active {
                FAILURE_CHECKS
            } else {
                RECOVERY_CHECKS
            };
            if self.streak >= required {
                self.active = active;
                self.streak = 0;
                if !active {
                    return self.recovered(day, enabled);
                }
            }
        }
        self.problem(day, active, enabled)
    }

    fn recovered(&mut self, day: AlertDay, enabled: bool) -> Option<ConditionAlert> {
        self.silenced_day = None;
        let alerted = self.last_alert.take().is_some();
        (alerted && day.enabled && enabled).then_some(ConditionAlert::Recovery)
    }

    fn problem(&mut self, day: AlertDay, active: bool, enabled: bool) -> Option<ConditionAlert> {
        if active
            && self.active
            && self.last_alert.is_none()
            && self.silenced_day.is_none_or(|date| date < day.date)
            && day.due(&mut self.last_alert, enabled)
        {
            self.silenced_day = None;
            return Some(ConditionAlert::Problem);
        }
        None
    }

    fn threshold(
        &mut self,
        day: AlertDay,
        at: DateTime<Utc>,
        value: Option<f64>,
        rule: &Threshold,
    ) -> Option<(ConditionAlert, f64)> {
        self.streak = 0;
        if self.limit != Some(rule.threshold) {
            self.limit = Some(rule.threshold);
            self.pending_since = None;
        }
        let Some(value) = value else {
            self.pending_since = None;
            return None;
        };
        self.observe_duration(day, at, value >= f64::from(rule.threshold), rule.enabled)
            .map(|alert| (alert, value))
    }

    fn observe_duration(
        &mut self,
        day: AlertDay,
        at: DateTime<Utc>,
        active: bool,
        enabled: bool,
    ) -> Option<ConditionAlert> {
        if active == self.active {
            self.pending_since = None;
        } else if at - *self.pending_since.get_or_insert(at) >= SERVER_CONFIRMATION {
            self.active = active;
            self.pending_since = None;
            if !active {
                return self.recovered(day, enabled);
            }
        }
        self.problem(day, active, enabled)
    }

    fn is_tracked(&self) -> bool {
        self.active || self.streak > 0 || self.pending_since.is_some()
    }
}

/// Alert history persisted per agent, including version-compatible condition state.
#[derive(Clone, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct ServerState {
    offline: Condition,
    #[serde(skip_serializing_if = "Option::is_none")]
    connection_check: Option<ConnectionCheck>,
    cpu: Condition,
    memory: Condition,
    swap: Condition,
    storage: BTreeMap<String, Condition>,
    containers: BTreeMap<String, ContainerState>,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
struct ConnectionCheck {
    last_seen_at: DateTime<Utc>,
    timeout_seconds: u32,
}

#[derive(Clone, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
struct ContainerState {
    unhealthy: Condition,
    restart_alert: Option<NaiveDate>,
    restarts: Option<u32>,
    started_at: Option<String>,
}

/// The most recent connection and telemetry timestamps seen by this evaluator.
#[derive(Clone, Copy, Default)]
pub struct ServerObservations {
    online_at: Option<DateTime<Utc>>,
    sample_at: Option<DateTime<Utc>>,
}

pub struct ServerReading<'a> {
    pub name: &'a str,
    pub last_seen_at: DateTime<Utc>,
    pub has_state: bool,
    pub sample: Option<&'a Value>,
    pub inventory: Option<&'a Value>,
}

pub fn is_offline(now: DateTime<Utc>, last_seen_at: DateTime<Utc>) -> bool {
    now - last_seen_at >= MAX_SAMPLE_GAP
}

impl ServerState {
    /// Advance one server's alert state from the current reading.
    pub fn evaluate(
        &mut self,
        seen: &mut ServerObservations,
        settings: &Settings,
        date: NaiveDate,
        now: DateTime<Utc>,
        server: ServerReading<'_>,
    ) -> Vec<ServerAlert> {
        let day = AlertDay {
            date,
            enabled: settings.enabled,
        };
        let mut messages = Vec::new();
        let offline = is_offline(now, server.last_seen_at);
        let previous_online = seen.online_at;
        if !server.has_state && now - server.last_seen_at >= SERVER_CONFIRMATION {
            // Start tracking existing outages without recording them on the first day.
            self.offline.active = true;
            self.offline.silenced_day = Some(day.date);
        } else if offline || is_new_observation(&mut seen.online_at, server.last_seen_at) {
            if offline && !self.offline.active {
                self.offline.pending_since = Some(server.last_seen_at);
            } else if !offline
                && previous_online.is_none_or(|last| server.last_seen_at - last >= MAX_SAMPLE_GAP)
            {
                self.offline.pending_since = None;
            }
            let at = if offline { now } else { server.last_seen_at };
            if let Some(alert) =
                self.offline
                    .observe_duration(day, at, offline, settings.server_offline)
            {
                messages.push(alert.connection(server.name));
            }
        }
        self.evaluate_telemetry(seen, settings, day, now, server, &mut messages);
        messages
    }

    /// Confirm connection changes on an independent cadence while evaluating live telemetry.
    pub fn evaluate_hosted(
        &mut self,
        seen: &mut ServerObservations,
        settings: &Settings,
        date: NaiveDate,
        now: DateTime<Utc>,
        server: ServerReading<'_>,
        check_connection: bool,
    ) -> Vec<ServerAlert> {
        let day = AlertDay {
            date,
            enabled: settings.enabled,
        };
        let mut messages = Vec::new();
        if check_connection {
            let timeout_seconds = settings
                .server_timeout_seconds
                .unwrap_or(DEFAULT_SERVER_TIMEOUT_SECONDS);
            let previous = self.connection_check.replace(ConnectionCheck {
                last_seen_at: server.last_seen_at,
                timeout_seconds,
            });
            if previous
                .as_ref()
                .is_none_or(|check| check.timeout_seconds != timeout_seconds)
            {
                self.offline.streak = 0;
                self.offline.pending_since = None;
            }
            let stale = now - server.last_seen_at >= TimeDelta::seconds(i64::from(timeout_seconds));
            // A single heartbeat cannot confirm recovery twice when the timeout exceeds the interval.
            let failed = stale
                || (self.offline.active
                    && previous.is_some_and(|check| server.last_seen_at <= check.last_seen_at));
            let enabled = settings.server_offline && !(self.offline.active && failed);
            if let Some(alert) = self.offline.observe(day, Some(failed), enabled) {
                messages.push(alert.connection(server.name));
            }
        }
        self.evaluate_telemetry(seen, settings, day, now, server, &mut messages);
        messages
    }

    fn evaluate_telemetry(
        &mut self,
        seen: &mut ServerObservations,
        settings: &Settings,
        day: AlertDay,
        now: DateTime<Utc>,
        server: ServerReading<'_>,
        messages: &mut Vec<ServerAlert>,
    ) {
        if is_offline(now, server.last_seen_at) {
            self.reset_resource_confirmation();
            self.reset_container_streaks();
        } else if let Some(sample) = server.sample {
            let previous = seen.sample_at;
            if let Some(at) = observed_at(sample)
                && is_new_observation(&mut seen.sample_at, at)
            {
                if previous.is_none_or(|last| at - last >= MAX_SAMPLE_GAP) {
                    self.reset_resource_confirmation();
                }
                self.host(day, at, settings, server.name, &sample["host"], messages);
                if sample["docker_available"] == true
                    && let Some(inventory) = server.inventory
                    && observed_at(inventory).is_some_and(|observed| observed <= at)
                    && let Some(containers) = inventory["containers"].as_array()
                {
                    // The agent sends inventory on change. Each successful Docker poll confirms it.
                    self.docker(day, settings, server.name, containers, messages);
                } else {
                    self.reset_container_streaks();
                }
            }
        } else {
            self.reset_resource_confirmation();
            self.reset_container_streaks();
        }
    }

    fn host(
        &mut self,
        day: AlertDay,
        at: DateTime<Utc>,
        settings: &Settings,
        name: &str,
        host: &Value,
        messages: &mut Vec<ServerAlert>,
    ) {
        for (state, rule, value, label, kind) in [
            (
                &mut self.cpu,
                &settings.cpu,
                host["cpu"].as_f64(),
                "CPU",
                Category::Cpu,
            ),
            (
                &mut self.memory,
                &settings.memory,
                used_percentage(&host["memory"]),
                "memory",
                Category::Memory,
            ),
            (
                &mut self.swap,
                &settings.swap,
                used_percentage(&host["swap"]),
                "swap",
                Category::Swap,
            ),
        ] {
            if let Some((alert, value)) = state.threshold(day, at, value, rule) {
                messages.push(ServerAlert {
                    kind,
                    state: alert.resource_state(),
                    message: alert.usage_message(format_args!("{name} {label} usage"), value),
                });
            }
        }
        if let Some(filesystems) = host["filesystems"].as_array() {
            let mut previous = std::mem::take(&mut self.storage);
            let mut checked = HashSet::with_capacity(filesystems.len());
            for disk in filesystems {
                let Some(path) = disk["path"].as_str().filter(|path| checked.insert(*path)) else {
                    continue;
                };
                let mut state = previous.remove(path).unwrap_or_default();
                if let Some((alert, value)) =
                    state.threshold(day, at, used_percentage(disk), &settings.storage)
                {
                    messages.push(ServerAlert {
                        kind: Category::Storage,
                        state: alert.resource_state(),
                        message: alert
                            .usage_message(format_args!("{name} storage at {path}"), value),
                    });
                }
                if state.is_tracked() {
                    self.storage.insert(path.to_string(), state);
                }
            }
            // A missing mount has no recovery reading. Keep its daily limit without retaining old mounts.
            self.storage
                .extend(previous.into_iter().filter_map(|(path, mut state)| {
                    state.pending_since = None;
                    state
                        .last_alert
                        .filter(|last| *last >= day.date)
                        .map(|_| (path, state))
                }));
        } else {
            for state in self.storage.values_mut() {
                state.pending_since = None;
            }
        }
    }

    fn docker(
        &mut self,
        day: AlertDay,
        settings: &Settings,
        name: &str,
        containers: &[Value],
        messages: &mut Vec<ServerAlert>,
    ) {
        let mut previous = std::mem::take(&mut self.containers);
        for container in containers {
            let Some(id) = container["id"].as_str().filter(|id| !id.is_empty()) else {
                continue;
            };
            let label = container["name"]
                .as_str()
                .filter(|value| !value.is_empty())
                .unwrap_or(id);
            let mut state = previous.remove(id).unwrap_or_default();
            let unhealthy = match container["health"].as_str() {
                Some("unhealthy") => Some(true),
                Some("healthy") => Some(false),
                _ => None,
            };
            match state
                .unhealthy
                .observe(day, unhealthy, settings.container_unhealthy)
            {
                Some(ConditionAlert::Problem) => {
                    messages.push(ServerAlert {
                        kind: Category::ContainerHealth,
                        state: State::Down,
                        message: format!("Container {label} on {name} is unhealthy"),
                    });
                }
                Some(ConditionAlert::Recovery) => {
                    messages.push(ServerAlert {
                        kind: Category::ContainerHealth,
                        state: State::Up,
                        message: format!("Container {label} on {name} is healthy again"),
                    });
                }
                None => {}
            }
            if let Some(count) = container["restart_count"]
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
            {
                let running = matches!(container["state"].as_str(), Some("running" | "paused"));
                let started_at = container["started_at"].as_str();
                let increased = state.restarts.is_some_and(|last| count > last);
                let completed =
                    running && started_at.is_some() && started_at != state.started_at.as_deref();
                if increased
                    && completed
                    && day.due(&mut state.restart_alert, settings.container_restart)
                {
                    messages.push(ServerAlert {
                        kind: Category::ContainerRestart,
                        state: State::Warning,
                        message: format!("Container {label} on {name} restarted automatically"),
                    });
                }
                // Docker can increment the count before a restart completes.
                if !increased || completed {
                    state.restarts = Some(count);
                    if let Some(started_at) = started_at {
                        state.started_at = Some(started_at.to_string());
                    }
                }
            }
            if state.unhealthy.is_tracked() || state.restarts.is_some() {
                self.containers.insert(id.to_string(), state);
            }
        }
    }

    fn reset_resource_confirmation(&mut self) {
        for state in [&mut self.cpu, &mut self.memory, &mut self.swap]
            .into_iter()
            .chain(self.storage.values_mut())
        {
            state.pending_since = None;
        }
    }

    fn reset_container_streaks(&mut self) {
        for state in self.containers.values_mut() {
            state.unhealthy.streak = 0;
        }
    }
}

fn used_percentage(usage: &Value) -> Option<f64> {
    let capacity = usage["capacity"].as_f64().filter(|value| *value > 0.0)?;
    Some(usage["used"].as_f64()? * 100.0 / capacity)
}

fn observed_at(sample: &Value) -> Option<DateTime<Utc>> {
    sample["observed_at"].as_str()?.parse().ok()
}

fn is_new_observation(previous: &mut Option<DateTime<Utc>>, at: DateTime<Utc>) -> bool {
    if previous.is_some_and(|last| at <= last) {
        return false;
    }
    *previous = Some(at);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn settings() -> Settings {
        serde_json::from_value(json!({
            "cpu": {"threshold": 95},
            "memory": {"threshold": 90},
            "storage": {"threshold": 95},
            "swap": {"threshold": 95}
        }))
        .unwrap()
    }

    #[test]
    fn thresholds_confirm_failures_and_recover_independently() {
        let settings = settings();
        let mut state = ServerState::default();
        let mut messages = Vec::new();
        let day = AlertDay {
            date: "2026-01-01".parse().unwrap(),
            enabled: true,
        };
        let mut host = json!({
            "cpu": 95,
            "memory": {"used": 90, "capacity": 100},
            "swap": {"used": 95, "capacity": 100},
            "filesystems": [
                {"path": "/", "used": 95, "capacity": 100},
                {"path": "/data", "used": 95, "capacity": 100}
            ]
        });
        let start: DateTime<Utc> = "2026-01-01T00:00:00Z".parse().unwrap();
        for second in 0..=60 {
            state.host(
                day,
                start + TimeDelta::seconds(second),
                &settings,
                "Server",
                &host,
                &mut messages,
            );
            assert_eq!(messages.len(), if second == 60 { 5 } else { 0 });
        }
        assert_eq!(
            messages
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>(),
            [
                "Server CPU usage is at 95.0%",
                "Server memory usage is at 90.0%",
                "Server swap usage is at 95.0%",
                "Server storage at / is at 95.0%",
                "Server storage at /data is at 95.0%",
            ]
        );
        for second in 61..=244 {
            let value = match second {
                61..=119 | 121..=181 => 94,
                _ => 95,
            };
            host["cpu"] = json!(value);
            host["filesystems"][0]["used"] = json!(value);
            state.host(
                day,
                start + TimeDelta::seconds(second),
                &settings,
                "Server",
                &host,
                &mut messages,
            );
            let expected = match second {
                61..=180 => 5,
                181..=241 => 7,
                _ => 9,
            };
            assert_eq!(messages.len(), expected);
        }
        assert_eq!(
            messages[5].message,
            "Server CPU usage is back to normal (94.0%)"
        );
        assert_eq!(
            messages[6].message,
            "Server storage at / is back to normal (94.0%)"
        );
        assert_eq!(messages[7].message, "Server CPU usage is at 95.0%");
        assert_eq!(messages[8].message, "Server storage at / is at 95.0%");
        let next_day = AlertDay {
            date: day.date.succ_opt().unwrap(),
            ..day
        };
        let tomorrow = start + TimeDelta::days(1);
        host["memory"]["used"] = json!(75);
        host["swap"]["used"] = json!(80);
        host["filesystems"][1]["used"] = json!(85);
        for second in 0..=60 {
            state.host(
                next_day,
                tomorrow + TimeDelta::seconds(second),
                &settings,
                "Server",
                &host,
                &mut messages,
            );
            assert_eq!(messages.len(), if second == 60 { 12 } else { 9 });
        }
        assert_eq!(
            messages[9..]
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>(),
            [
                "Server memory usage is back to normal (75.0%)",
                "Server swap usage is back to normal (80.0%)",
                "Server storage at /data is back to normal (85.0%)",
            ]
        );
    }

    #[test]
    fn container_health_requires_fresh_checks_and_confirmed_recovery() {
        let settings = settings();
        let mut state = ServerState::default();
        let mut messages = Vec::new();
        let mut seen = ServerObservations::default();
        let start: DateTime<Utc> = "2026-01-01T00:00:00Z".parse().unwrap();
        for (offset, health, expected) in [
            (0, "unhealthy", 0),
            (0, "unhealthy", 0),
            (1, "unhealthy", 0),
            (2, "starting", 0),
            (3, "unhealthy", 0),
            (4, "unhealthy", 0),
            (5, "unhealthy", 1),
            (6, "healthy", 1),
            (6, "healthy", 1),
            (7, "unhealthy", 1),
            (8, "healthy", 1),
            (9, "none", 1),
            (10, "healthy", 1),
            (11, "healthy", 2),
            (12, "healthy", 2),
            (13, "unhealthy", 2),
            (14, "unhealthy", 2),
            (15, "unhealthy", 3),
        ] {
            let at = start + TimeDelta::seconds(offset);
            let sample = json!({"observed_at": at, "docker_available": true});
            let inventory = json!({
                "observed_at": at,
                "containers": [{"id": "container", "name": "worker", "health": health}]
            });
            messages.extend(state.evaluate(
                &mut seen,
                &settings,
                at.date_naive(),
                at,
                ServerReading {
                    name: "Server",
                    last_seen_at: at,
                    has_state: true,
                    sample: Some(&sample),
                    inventory: Some(&inventory),
                },
            ));
            assert_eq!(messages.len(), expected);
        }
        assert_eq!(
            (messages[0].kind, messages[0].state),
            (Category::ContainerHealth, State::Down)
        );
        assert_eq!(
            messages[1].message,
            "Container worker on Server is healthy again"
        );
    }

    #[test]
    fn legacy_condition_dates_preserve_the_existing_daily_limit() {
        let mut state: ServerState = serde_json::from_value(json!({
            "offline": null,
            "cpu": "2026-01-01",
            "storage": {"/": "2026-01-01"},
            "containers": {"worker": {"unhealthy": "2026-01-01", "restarts": 1}}
        }))
        .unwrap();
        let day = AlertDay {
            date: "2026-01-01".parse().unwrap(),
            enabled: true,
        };
        assert!(!state.offline.active);
        assert!(state.cpu.active);
        assert_eq!(state.cpu.observe(day, Some(true), true), None);
        assert_eq!(state.storage["/"].last_alert, Some(day.date));
        assert_eq!(
            state.containers["worker"].unhealthy.last_alert,
            Some(day.date)
        );
        assert_eq!(state.containers["worker"].restarts, Some(1));
    }

    #[test]
    fn missing_readings_and_threshold_changes_interrupt_confirmation() {
        let mut state = Condition::default();
        let mut rule = Threshold {
            enabled: true,
            threshold: 95,
        };
        let day = AlertDay {
            date: "2026-01-01".parse().unwrap(),
            enabled: true,
        };
        let start: DateTime<Utc> = "2026-01-01T00:00:00Z".parse().unwrap();
        for second in 0..=180 {
            let reading = match second {
                59 => None,
                120 => {
                    rule.threshold = 96;
                    Some(99.0)
                }
                _ => Some(99.0),
            };
            let expected = (second == 180).then_some((ConditionAlert::Problem, 99.0));
            assert_eq!(
                state.threshold(day, start + TimeDelta::seconds(second), reading, &rule),
                expected
            );
        }
        for second in 181..=302 {
            let reading = (second != 240).then_some(94.0);
            let expected = (second == 301).then_some((ConditionAlert::Recovery, 94.0));
            assert_eq!(
                state.threshold(day, start + TimeDelta::seconds(second), reading, &rule),
                expected
            );
        }
    }

    #[test]
    fn restart_requires_an_increased_count_and_a_new_start() {
        let settings = settings();
        let mut state = ServerState::default();
        let mut messages = Vec::new();
        for (state_name, count, started_at, expected) in [
            ("running", Some(4), "2026-01-01T00:00:00Z", 0),
            ("running", Some(0), "2026-01-01T00:00:01Z", 0),
            ("restarting", Some(1), "2026-01-01T00:00:01Z", 0),
            ("running", Some(1), "2026-01-01T00:00:01Z", 0),
            ("running", None, "2026-01-01T00:00:02Z", 0),
            ("running", Some(1), "2026-01-01T00:00:02Z", 1),
            ("running", Some(1), "2026-01-01T00:00:02Z", 1),
            ("running", Some(2), "2026-01-01T00:00:03Z", 1),
            ("running", Some(2), "2026-01-02T00:00:03Z", 1),
            ("running", Some(3), "2026-01-02T00:00:04Z", 2),
        ] {
            let container = json!({
                "id": "container", "name": "worker", "state": state_name,
                "restart_count": count, "started_at": started_at
            });
            let day = AlertDay {
                date: started_at[..10].parse().unwrap(),
                enabled: true,
            };
            state.docker(day, &settings, "Server", &[container], &mut messages);
            assert_eq!(messages.len(), expected);
        }
    }

    #[test]
    fn notification_message_keeps_utf8_within_the_payload_limit() {
        let message = format!("{}\n😀", "x".repeat(1022));
        let saved = notification_message(&message);
        assert_eq!(saved.len(), 1023);
        assert!(saved.ends_with(' '));
        assert_eq!(notification_message(&"😀".repeat(256)).len(), 1024);
    }
}

#[derive(Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Filters {
    pub search: Option<String>,
    pub source: Option<Source>,
    pub after: Option<String>,
}
