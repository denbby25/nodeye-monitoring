//! State transitions for accepted uptime results.

use chrono::{DateTime, NaiveDate, TimeDelta, Utc};

use crate::{
    alerts::{Category, State},
    protocol::UptimeResult,
};

pub fn observation_time(result: &UptimeResult, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let observed = DateTime::from_timestamp_millis(result.observed_millis)?;
    (observed >= now - TimeDelta::days(30)
        && observed <= now + TimeDelta::minutes(5)
        && result.latency_ms.is_none_or(|value| value <= 60_000)
        && result.message.len() <= 160)
        .then_some(observed)
}

pub struct PreviousCheck<'a> {
    pub status: &'a str,
    pub failures: i32,
    pub successes: i32,
    pub retries: i32,
    pub alert_day: Option<NaiveDate>,
}

pub struct CheckTransition<'a> {
    pub status: &'a str,
    pub failures: i32,
    pub successes: i32,
    pub alert_day: Option<NaiveDate>,
    pub status_changed: bool,
    pub recovered: bool,
}

impl<'a> PreviousCheck<'a> {
    pub fn apply(self, result: &UptimeResult) -> CheckTransition<'a> {
        let success = result.latency_ms.is_some();
        let confirmed_up = success && (self.successes >= 1 || self.status == "pending");
        let status = if result.pending {
            "pending"
        } else if !success && self.failures >= self.retries {
            "down"
        } else if confirmed_up {
            "up"
        } else {
            self.status
        };
        let status_changed = matches!(status, "up" | "down") && status != self.status;
        CheckTransition {
            status,
            failures: if result.pending || success {
                0
            } else {
                self.failures.saturating_add(1).min(11)
            },
            successes: if success {
                self.successes.saturating_add(1).min(2)
            } else {
                0
            },
            alert_day: if confirmed_up { None } else { self.alert_day },
            status_changed,
            recovered: status_changed
                && self.status == "down"
                && status == "up"
                && self.alert_day.is_some(),
        }
    }
}

pub struct AlertReading<'a> {
    pub name: &'a str,
    pub check: &'a CheckTransition<'a>,
    pub maintenance: bool,
    pub certificate_alert_day: Option<NaiveDate>,
    pub certificate_alert_days: i64,
}

pub struct AlertTransition {
    pub clear_certificate_alert: bool,
    pub events: Vec<Alert>,
}

pub struct Alert {
    pub category: Category,
    pub state: State,
    pub message: String,
}

impl AlertReading<'_> {
    pub fn apply(self, result: &UptimeResult, inserted: bool) -> AlertTransition {
        let certificate_cleared = result.certificate_days.filter(|days| {
            self.certificate_alert_day.is_some() && i64::from(*days) > self.certificate_alert_days
        });
        let mut events = Vec::new();
        if !self.maintenance {
            let mut push = |category, state, message| {
                events.push(Alert {
                    category,
                    state,
                    message,
                })
            };
            if result.latency_ms.is_none()
                && self.check.status == "down"
                && self.check.alert_day.is_none()
            {
                push(
                    Category::UptimeCheck,
                    State::Down,
                    format!("{} is down", self.name),
                );
            }
            if inserted && self.check.recovered {
                push(
                    Category::UptimeCheck,
                    State::Up,
                    format!("{} is back up", self.name),
                );
            }
            if self.certificate_alert_days > 0 {
                if let Some(days) = result.certificate_days.filter(|days| {
                    self.certificate_alert_day.is_none()
                        && i64::from(*days) <= self.certificate_alert_days
                }) {
                    push(
                        Category::TlsCertificate,
                        State::Warning,
                        format!("TLS certificate for {} expires in {days} days", self.name),
                    );
                }
                if let Some(days) = certificate_cleared.filter(|_| !result.pending) {
                    push(
                        Category::TlsCertificate,
                        State::Up,
                        format!(
                            "TLS certificate for {} is back within limits ({days} days remaining)",
                            self.name
                        ),
                    );
                }
            }
        }
        AlertTransition {
            clear_certificate_alert: certificate_cleared.is_some(),
            events,
        }
    }
}
