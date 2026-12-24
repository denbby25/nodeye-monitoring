//! Validation and bounded stream state for connected agents.

use std::{ops::RangeInclusive, time::Duration};

use tokio::{sync::mpsc, time::Instant};
use tonic::Status;
use uuid::Uuid;

use crate::protocol::{self as wire, ServerFrame, server_frame::Payload};

pub const COMMAND_CAPACITY: usize = 32;

pub fn boot_id(
    agent: Uuid,
    hello: Option<wire::AgentHello>,
) -> Result<(Uuid, wire::AgentHello), Status> {
    let hello = hello
        .filter(|hello| hello.agent_id == agent.to_string() && hello.poll_interval_ms == 1_000)
        .ok_or_else(|| Status::invalid_argument("valid agent hello required"))?;
    let boot =
        Uuid::parse_str(&hello.boot_id).map_err(|_| Status::invalid_argument("invalid boot ID"))?;
    Ok((boot, hello))
}

pub struct FrameBudget {
    window: Instant,
    remaining: usize,
}

impl Default for FrameBudget {
    fn default() -> Self {
        Self {
            window: Instant::now(),
            remaining: Self::PER_SECOND,
        }
    }
}

impl FrameBudget {
    const PER_SECOND: usize = 300;

    pub fn receive(&mut self, requested_stream: bool) -> Result<(), Status> {
        if self.window.elapsed() >= Duration::from_secs(1) {
            self.window = Instant::now();
            self.remaining = Self::PER_SECOND;
        }
        if !requested_stream {
            self.remaining = self
                .remaining
                .checked_sub(1)
                .ok_or_else(|| Status::resource_exhausted("frame rate exceeded"))?;
        }
        Ok(())
    }
}

pub fn sequence(boot: Uuid, reported_boot: &str, value: u64) -> Option<i64> {
    if reported_boot != boot.to_string() {
        return None;
    }
    i64::try_from(value).ok().filter(|value| *value > 0)
}

#[derive(Debug, PartialEq, Eq)]
pub enum CursorAdvance {
    Invalid,
    Replayed,
    Advance(RangeInclusive<i64>),
}

/// Evaluate a contiguous range against the cursor held by the adapter's transaction.
pub fn advance(through: i64, received: RangeInclusive<i64>) -> CursorAdvance {
    let (first, last) = received.into_inner();
    if first <= 0 || last < first || first > through.saturating_add(1) {
        CursorAdvance::Invalid
    } else if last <= through {
        CursorAdvance::Replayed
    } else {
        CursorAdvance::Advance((through + 1)..=last)
    }
}

pub fn metric_sequence_error() -> Status {
    Status::invalid_argument("noncontiguous metric sequence")
}

pub fn gap_sequence_error() -> Status {
    Status::invalid_argument("invalid telemetry gap")
}

pub fn send(
    sender: &mpsc::Sender<Result<ServerFrame, Status>>,
    payload: Payload,
) -> Result<(), Status> {
    sender
        .try_send(Ok(ServerFrame {
            payload: Some(payload),
        }))
        .map_err(|_| Status::resource_exhausted("agent receive queue is full"))
}

pub fn watch_telemetry(
    sender: &mpsc::Sender<Result<ServerFrame, Status>>,
    zone: &str,
) -> Result<(), Status> {
    send(
        sender,
        Payload::WatchTelemetry(wire::WatchTelemetry {
            interval_ms: 1_000,
            time_zone: zone.to_owned(),
            report_agent_data: true,
        }),
    )
}

pub fn acknowledge(
    sender: &mpsc::Sender<Result<ServerFrame, Status>>,
    boot: Uuid,
    through: i64,
) -> Result<(), Status> {
    send(
        sender,
        Payload::TelemetryAck(wire::TelemetryAck {
            boot_id: boot.to_string(),
            through_sequence: through as u64,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observes_duplicate_and_overlapping_sequences() {
        assert_eq!(advance(3, 1..=3), CursorAdvance::Replayed);
        assert_eq!(advance(3, 2..=6), CursorAdvance::Advance(4..=6));
        assert_eq!(advance(3, 5..=6), CursorAdvance::Invalid);
        assert_eq!(
            advance(i64::MAX, i64::MAX..=i64::MAX),
            CursorAdvance::Replayed
        );
    }

    #[test]
    fn rejects_another_boot_and_unrepresentable_sequences() {
        let boot = Uuid::new_v4();
        assert_eq!(sequence(boot, &boot.to_string(), 1), Some(1));
        assert_eq!(sequence(boot, &Uuid::nil().to_string(), 1), None);
        assert_eq!(sequence(boot, &boot.to_string(), u64::MAX), None);
    }
}
