//! Uptime summary and history projections.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const EVENT_PAGE_SIZE: usize = 100;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventCursor {
    pub observed_at: DateTime<Utc>,
    pub probe: Uuid,
}

#[derive(Serialize)]
pub struct Event {
    pub probe: Uuid,
    pub name: String,
    pub observed_at: DateTime<Utc>,
    pub timestamp: String,
    pub status: String,
    pub message: Option<String>,
}

#[derive(Serialize)]
pub struct EventPage {
    pub events: Vec<Event>,
    pub next: Option<EventCursor>,
}

impl EventPage {
    pub fn new(mut events: Vec<Event>) -> Self {
        let has_more = events.len() > EVENT_PAGE_SIZE;
        events.truncate(EVENT_PAGE_SIZE);
        let next = if has_more {
            events.last().map(|event| EventCursor {
                observed_at: event.observed_at,
                probe: event.probe,
            })
        } else {
            None
        };
        Self { events, next }
    }
}

#[derive(Clone, Copy, Deserialize)]
pub enum Range {
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
    #[serde(rename = "30d")]
    Month,
    #[serde(rename = "1y")]
    Year,
}

impl Range {
    pub fn seconds(self) -> i64 {
        match self {
            Self::Hour => 3_600,
            Self::Day => 86_400,
            Self::Week => 7 * 86_400,
            Self::Month => 30 * 86_400,
            Self::Year => 366 * 86_400,
        }
    }
}

#[derive(Serialize)]
pub struct Summary {
    pub average_ms: Option<f64>,
    pub month: Option<f64>,
    pub year: Option<f64>,
}

impl Summary {
    pub fn from_counts(average_ms: Option<f64>, month: (i64, i64), older: (i64, i64)) -> Self {
        let percentage = |up, checks| (checks > 0).then(|| 100.0 * up as f64 / checks as f64);
        Self {
            average_ms,
            month: percentage(month.0, month.1),
            year: percentage(month.0 + older.0, month.1 + older.1),
        }
    }
}

#[derive(Serialize)]
pub struct Chart {
    pub start: i64,
    pub end: i64,
    pub points: Vec<Point>,
}

impl Chart {
    pub fn new(start_seconds: i64, end_seconds: i64, points: Vec<(i64, Option<f64>)>) -> Self {
        Self {
            start: start_seconds * 1_000,
            end: end_seconds * 1_000,
            points: points
                .into_iter()
                .map(|(time, value)| Point { time, value })
                .collect(),
        }
    }
}

#[derive(Serialize)]
pub struct Point {
    pub time: i64,
    pub value: Option<f64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn summary_uses_check_counts_and_keeps_empty_windows_null() {
        assert_eq!(
            json!(Summary::from_counts(None, (0, 0), (0, 0))),
            json!({"average_ms":null,"month":null,"year":null})
        );
        assert_eq!(
            json!(Summary::from_counts(Some(25.0), (3, 4), (1, 4))),
            json!({"average_ms":25.0,"month":75.0,"year":50.0})
        );
    }
}
