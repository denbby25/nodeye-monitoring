use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

pub const LIST_HEARTBEAT_SLOTS: usize = 24;
pub const DETAIL_HEARTBEAT_SLOTS: usize = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeartbeatStatus {
    Up,
    Down,
    Pending,
}

impl HeartbeatStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
            Self::Pending => "pending",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HeartbeatCheck {
    pub bucket: i64,
    pub observed_at: DateTime<Utc>,
    pub success: bool,
    pub pending: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeartbeatSlot {
    pub status: Option<HeartbeatStatus>,
    pub observed_at: Option<DateTime<Utc>>,
}

/// Checks arrive newest first for each probe. Retain one check per rounded slot.
pub struct Candidates<Id> {
    slots: i64,
    checks: Vec<(Id, HeartbeatCheck)>,
}

impl<Id: PartialEq> Candidates<Id> {
    pub fn new(slots: i64) -> Self {
        Self {
            slots,
            checks: Vec::new(),
        }
    }

    pub fn push(
        &mut self,
        probe: Id,
        anchor: DateTime<Utc>,
        interval: i32,
        observed_at: DateTime<Utc>,
        success: bool,
        pending: bool,
    ) {
        if interval <= 0 || observed_at > anchor {
            return;
        }
        let elapsed = (anchor - observed_at)
            .num_microseconds()
            .unwrap_or(i64::MAX);
        let width = i64::from(interval) * 1_000_000;
        let bucket = elapsed.saturating_add(width / 2) / width;
        if bucket > self.slots
            || self
                .checks
                .last()
                .is_some_and(|(id, check)| *id == probe && check.bucket == bucket)
        {
            return;
        }
        self.checks.push((
            probe,
            HeartbeatCheck {
                bucket,
                observed_at,
                success,
                pending,
            },
        ));
    }

    pub fn finish(self) -> Vec<(Id, HeartbeatCheck)> {
        self.checks
    }
}

pub fn build_slots(
    anchor: Option<DateTime<Utc>>,
    interval_seconds: i64,
    slot_count: usize,
    now: DateTime<Utc>,
    checks: &[HeartbeatCheck],
) -> Vec<HeartbeatSlot> {
    let mut slots = vec![
        HeartbeatSlot {
            status: None,
            observed_at: None
        };
        slot_count
    ];
    let Some(anchor) = anchor else {
        return slots;
    };
    if interval_seconds <= 0 || slot_count == 0 {
        return slots;
    }
    let elapsed = (now - anchor).num_seconds().max(0);
    let tail = usize::try_from(elapsed / interval_seconds)
        .unwrap_or(usize::MAX)
        .min(slot_count);
    for check in checks {
        let Ok(bucket) = usize::try_from(check.bucket) else {
            continue;
        };
        let Some(index) = bucket.checked_add(tail) else {
            continue;
        };
        if index >= slot_count {
            continue;
        }
        let slot = &mut slots[index];
        if slot.status.is_some() {
            continue;
        }
        let status = if check.pending {
            HeartbeatStatus::Pending
        } else if check.success {
            HeartbeatStatus::Up
        } else {
            HeartbeatStatus::Down
        };
        *slot = HeartbeatSlot {
            status: Some(status),
            observed_at: Some(check.observed_at),
        };
    }
    slots
}

fn probe_anchor(probe: &Value) -> Option<DateTime<Utc>> {
    probe["last_checked_at"]
        .as_str()
        .and_then(|anchor| anchor.parse().ok())
}

fn probe_builder_now(
    probe: &Value,
    anchor: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> DateTime<Utc> {
    if probe["enabled"].as_bool().unwrap_or(true) {
        now
    } else {
        anchor.unwrap_or(now)
    }
}

pub fn apply_heartbeats(
    probes: &mut [Value],
    checks: &HashMap<String, Vec<HeartbeatCheck>>,
    now: DateTime<Utc>,
) {
    for probe in probes {
        let Some(id) = probe["id"].as_str().map(str::to_owned) else {
            continue;
        };
        let anchor = probe_anchor(probe);
        let slots = build_slots(
            anchor,
            probe["interval_seconds"].as_i64().unwrap_or(0),
            LIST_HEARTBEAT_SLOTS,
            probe_builder_now(probe, anchor, now),
            checks.get(&id).map(Vec::as_slice).unwrap_or(&[]),
        );
        probe["heartbeats"] = Value::Array(
            slots
                .into_iter()
                .map(|slot| match slot.status {
                    Some(status) => json!(status.as_str()),
                    None => Value::Null,
                })
                .collect(),
        );
    }
}

pub fn selected_heartbeat_slots(
    probe: &Value,
    checks: &[HeartbeatCheck],
    now: DateTime<Utc>,
    slot_count: usize,
) -> Vec<Value> {
    let anchor = probe_anchor(probe);
    build_slots(
        anchor,
        probe["interval_seconds"].as_i64().unwrap_or(0),
        slot_count,
        probe_builder_now(probe, anchor, now),
        checks,
    )
    .into_iter()
    .map(|slot| {
        json!({
            "status": slot.status.map(HeartbeatStatus::as_str),
            "observed_at": slot.observed_at,
        })
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde_json::{Value, json};
    use std::collections::HashMap;

    fn at(seconds: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + seconds, 0).unwrap()
    }

    fn check(
        bucket: i64,
        observed_at: DateTime<Utc>,
        success: bool,
        pending: bool,
    ) -> HeartbeatCheck {
        HeartbeatCheck {
            bucket,
            observed_at,
            success,
            pending,
        }
    }

    fn empty() -> HeartbeatSlot {
        HeartbeatSlot {
            status: None,
            observed_at: None,
        }
    }

    fn slot(status: HeartbeatStatus, observed_at: DateTime<Utc>) -> HeartbeatSlot {
        HeartbeatSlot {
            status: Some(status),
            observed_at: Some(observed_at),
        }
    }

    #[test]
    fn no_anchor_returns_all_no_data() {
        assert_eq!(build_slots(None, 60, 3, at(0), &[]), vec![empty(); 3]);
    }

    #[test]
    fn fresh_check_occupies_newest_slot() {
        let checks = [check(0, at(0), true, false)];
        assert_eq!(
            build_slots(Some(at(0)), 60, 3, at(10), &checks),
            vec![slot(HeartbeatStatus::Up, at(0)), empty(), empty()]
        );
    }

    #[test]
    fn one_elapsed_interval_is_one_no_data() {
        let checks = [check(0, at(0), true, false)];
        assert_eq!(
            build_slots(Some(at(0)), 60, 3, at(60), &checks),
            vec![empty(), slot(HeartbeatStatus::Up, at(0)), empty()]
        );
    }

    #[test]
    fn elapsed_intervals_become_tail_no_data() {
        let checks = [check(0, at(0), true, false)];
        assert_eq!(
            build_slots(Some(at(0)), 60, 4, at(120), &checks),
            vec![empty(), empty(), slot(HeartbeatStatus::Up, at(0)), empty()]
        );
    }

    #[test]
    fn now_before_anchor_does_not_add_tail() {
        let checks = [check(0, at(0), true, false)];
        assert_eq!(
            build_slots(Some(at(0)), 60, 2, at(-30), &checks),
            vec![slot(HeartbeatStatus::Up, at(0)), empty()]
        );
    }

    #[test]
    fn interior_gap_stays_no_data() {
        let checks = [
            check(0, at(0), true, false),
            check(2, at(-120), false, false),
        ];
        assert_eq!(
            build_slots(Some(at(0)), 60, 4, at(0), &checks),
            vec![
                slot(HeartbeatStatus::Up, at(0)),
                empty(),
                slot(HeartbeatStatus::Down, at(-120)),
                empty()
            ]
        );
    }

    #[test]
    fn gap_is_preserved_after_resume() {
        let checks = [
            check(0, at(0), true, false),
            check(3, at(-180), true, false),
        ];
        assert_eq!(
            build_slots(Some(at(0)), 60, 5, at(0), &checks),
            vec![
                slot(HeartbeatStatus::Up, at(0)),
                empty(),
                empty(),
                slot(HeartbeatStatus::Up, at(-180)),
                empty()
            ]
        );
    }

    #[test]
    fn latest_check_wins_inside_a_bucket() {
        let checks = [check(0, at(0), false, false), check(0, at(-5), true, false)];
        assert_eq!(
            build_slots(Some(at(0)), 60, 1, at(0), &checks),
            vec![slot(HeartbeatStatus::Down, at(0))]
        );
    }

    #[test]
    fn pending_check_occupies_slot() {
        let checks = [check(0, at(0), false, true)];
        assert_eq!(
            build_slots(Some(at(0)), 60, 1, at(0), &checks),
            vec![slot(HeartbeatStatus::Pending, at(0))]
        );
    }

    #[test]
    fn tail_equal_to_slot_count_is_all_no_data() {
        assert_eq!(
            build_slots(Some(at(0)), 60, 3, at(180), &[]),
            vec![empty(); 3]
        );
    }

    #[test]
    fn frozen_window_does_not_age() {
        let checks = [check(0, at(0), true, false)];
        assert_eq!(
            build_slots(Some(at(0)), 60, 2, at(0), &checks),
            vec![slot(HeartbeatStatus::Up, at(0)), empty()]
        );
    }

    #[test]
    fn out_of_window_buckets_are_ignored() {
        let checks = [
            check(-1, at(60), true, false),
            check(3, at(-180), true, false),
        ];
        assert_eq!(
            build_slots(Some(at(0)), 60, 3, at(0), &checks),
            vec![empty(); 3]
        );
    }

    #[test]
    fn apply_heartbeats_marks_missed_tail() {
        let anchor = at(0);
        let mut probes = vec![json!({
            "id": "probe",
            "interval_seconds": 60,
            "enabled": true,
            "last_checked_at": anchor,
        })];
        let mut checks = HashMap::new();
        checks.insert("probe".into(), vec![check(0, anchor, true, false)]);
        apply_heartbeats(&mut probes, &checks, at(120));
        let heartbeats = probes[0]["heartbeats"].as_array().unwrap();
        assert_eq!(heartbeats.len(), 24);
        assert_eq!(heartbeats[0], Value::Null);
        assert_eq!(heartbeats[1], Value::Null);
        assert_eq!(heartbeats[2], "up");
        assert_eq!(heartbeats[3], Value::Null);
    }

    #[test]
    fn apply_heartbeats_freezes_disabled_probes() {
        let anchor = at(0);
        let mut probes = vec![json!({
            "id": "probe",
            "interval_seconds": 60,
            "enabled": false,
            "last_checked_at": anchor,
        })];
        let mut checks = HashMap::new();
        checks.insert("probe".into(), vec![check(0, anchor, true, false)]);
        apply_heartbeats(&mut probes, &checks, at(120));
        let heartbeats = probes[0]["heartbeats"].as_array().unwrap();
        assert_eq!(heartbeats[0], "up");
    }

    #[test]
    fn selected_heartbeat_slots_include_observed_at() {
        let anchor = at(0);
        let probe = json!({
            "interval_seconds": 60,
            "enabled": true,
            "last_checked_at": anchor,
        });
        let slots = selected_heartbeat_slots(&probe, &[check(0, anchor, true, false)], at(0), 2);
        assert_eq!(slots[0]["status"], "up");
        assert_eq!(slots[0]["observed_at"], json!(anchor));
        assert_eq!(slots[1]["status"], Value::Null);
    }
}
