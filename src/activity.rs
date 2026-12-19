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

pub const STORAGE_LIMIT: usize = 100;
pub const STORAGE_MIN_BYTES: u64 = 1_000_000;

pub fn valid_storage_request(request: &wire::ReadStorageScan) -> bool {
    !request.mount.is_empty()
        && request.mount.len() <= 4096
        && request.directory.len() <= 4096
        && (!request.largest || request.directory.is_empty())
        && (request.directory.is_empty()
            || request
                .directory
                .split('/')
                .all(|part| !matches!(part, "" | "." | "..")))
        && request.offset < STORAGE_LIMIT as u32
        && (1..=STORAGE_LIMIT as u32).contains(&request.limit)
}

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
    RefreshStorage {
        mount: String,
    },
    StorageScan {
        mount: String,
        #[serde(default)]
        directory: String,
        #[serde(default)]
        largest: bool,
        #[serde(default)]
        offset: u32,
        limit: Option<u32>,
        #[serde(default)]
        ascending: bool,
    },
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
        Query::RefreshStorage { mount } => {
            if mount.is_empty() || mount.len() > 4096 {
                return Err(Problem(
                    http::StatusCode::BAD_REQUEST,
                    "invalid_storage_mount",
                    "Select a mounted filesystem.",
                ));
            }
            Read::RefreshStorage(wire::RefreshStorage { mount })
        }
        Query::StorageScan {
            mount,
            directory,
            largest,
            offset,
            limit,
            ascending,
        } => {
            let request = wire::ReadStorageScan {
                mount,
                directory,
                largest,
                offset,
                limit: limit.unwrap_or(20),
                ascending,
            };
            if !valid_storage_request(&request) {
                return Err(Problem(
                    http::StatusCode::BAD_REQUEST,
                    "invalid_storage_query",
                    "Invalid storage path or page.",
                ));
            }
            Read::StorageScan(request)
        }
        Query::DockerEvents => Read::DockerEvents(wire::ReadDockerEvents {}),
    };
    let reply = gateway.read_activity(agent, query.clone()).await?;
    match (query, reply) {
        (Read::ProcessPeaks(_), Reply::ProcessPeaks(peaks)) => Ok(json!({
            "processes": peaks.rows.into_iter().take(PROCESS_LIMIT)
                .filter(|row| row.value.is_finite() && row.value > 0.0)
                .map(|row| json!({"pid": row.pid, "name":row.name,"value":row.value}))
                .collect::<Vec<_>>()
        })),
        (Read::RefreshStorage(_), Reply::StorageRefresh(ack)) => {
            if ack.revision <= 0 {
                return Err(Problem(
                    http::StatusCode::CONFLICT,
                    "mount_unavailable",
                    "This mount is no longer available.",
                ));
            }
            Ok(json!({"revision":ack.revision}))
        }
        (Read::StorageScan(request), Reply::StorageScan(scan)) => {
            let entries = |rows: Vec<wire::StorageEntry>, limit: usize| {
                rows.into_iter()
                .take(limit)
                .filter(|entry| entry.bytes >= STORAGE_MIN_BYTES && !entry.name.is_empty() && entry.name.len() <= 4096)
                .map(|entry| json!({"name":entry.name,"bytes":entry.bytes,"directory":entry.directory}))
                .collect::<Vec<_>>()
            };
            Ok(json!({
                "revision":scan.revision, "bytes":scan.bytes, "total":scan.total.min(STORAGE_LIMIT as u32),
                "partial":scan.partial, "missing":scan.missing,
                "rows":entries(scan.rows, request.limit as usize), "breakdown":entries(scan.breakdown, 8)
            }))
        }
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
