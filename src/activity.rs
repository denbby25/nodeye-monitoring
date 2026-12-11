use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    charts::Range,
    gateway::{Gateway, Problem},
    protocol::{
        self as wire, activity_history::Result as Reply, read_activity_history::Query as Read,
    },
};

pub const PROCESS_LIMIT: usize = 20;
pub const DOCKER_EVENT_LIMIT: usize = 200;
pub const MAX_PROCESS_WINDOW_MILLIS: i64 = 30 * 86_400_000;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Query {
    ProcessPeaks {
        metric: ProcessMetric,
        range: Range,
        end: Option<i64>,
    },
    DockerEvents,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessMetric {
    Cpu,
    Memory,
}

pub async fn read(gateway: &Gateway, agent: Uuid, query: Query) -> Result<Value, Problem> {
    let query = match query {
        Query::ProcessPeaks { metric, range, end } => {
            let end = end
                .and_then(DateTime::from_timestamp_millis)
                .unwrap_or_else(Utc::now);
            let window = range.window(end);
            let metric = match metric {
                ProcessMetric::Cpu => wire::ProcessSort::Cpu,
                ProcessMetric::Memory => wire::ProcessSort::Memory,
            };
            Read::ProcessPeaks(wire::ReadProcessPeaks {
                start_millis: window.start,
                end_millis: window.end,
                metric: metric.into(),
            })
        }
        Query::DockerEvents => Read::DockerEvents(wire::ReadDockerEvents {}),
    };
    let reply = gateway.read_activity(agent, query).await?;
    match (query, reply) {
        (Read::ProcessPeaks(_), Reply::ProcessPeaks(peaks)) => Ok(json!({
            "processes": peaks.rows.into_iter().take(PROCESS_LIMIT)
                .filter(|row| row.value.is_finite() && row.value > 0.0)
                .map(|row| json!({"pid": row.pid, "name":row.name,"value":row.value}))
                .collect::<Vec<_>>()
        })),
        (Read::DockerEvents(_), Reply::DockerEvents(events)) => Ok(json!({
            "events": events.rows.into_iter().take(DOCKER_EVENT_LIMIT)
                .filter_map(|event| Some(json!({
                    "observed_at": DateTime::<Utc>::from_timestamp_millis(event.observed_at_millis)?,
                    "type": event.resource_type,
                    "action": event.action,
                    "resource_id": event.resource_id,
                    "name": event.name
                })))
                .collect::<Vec<_>>()
        })),
        _ => Err(Problem::UNAVAILABLE),
    }
}
