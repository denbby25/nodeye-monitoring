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

pub const STORAGE_PAGE_LIMIT: u32 = 100;
pub const STORAGE_READ_SECONDS: u64 = 50;

fn valid_storage_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && name.len() <= 255 && !name.contains(['/', '\0'])
}

pub fn valid_storage_request(request: &wire::ReadStorageDirectory) -> bool {
    !request.mount.is_empty()
        && request.mount.len() <= 4096
        && !request.mount.contains('\0')
        && request.directory.len() <= 4096
        && (request.directory.is_empty() || request.directory.split('/').all(valid_storage_name))
        && (1..=STORAGE_PAGE_LIMIT).contains(&request.limit)
        && request
            .after
            .as_ref()
            .is_none_or(|cursor| valid_storage_name(&cursor.name))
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
    StorageDirectory {
        mount: String,
        #[serde(default)]
        directory: String,
        limit: Option<u32>,
        after: Option<StorageCursor>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageCursor {
    bytes: u64,
    name: String,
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
        Query::StorageDirectory {
            mount,
            directory,
            limit,
            after,
        } => {
            let request = wire::ReadStorageDirectory {
                mount,
                directory,
                limit: limit.unwrap_or(20),
                progressive: false,
                after: after.map(|cursor| wire::StorageCursor {
                    bytes: cursor.bytes,
                    name: cursor.name,
                }),
            };
            if !valid_storage_request(&request) {
                return Err(Problem(
                    http::StatusCode::BAD_REQUEST,
                    "invalid_storage_query",
                    "Invalid storage path or page.",
                ));
            }
            Read::StorageDirectory(request)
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
        (Read::StorageDirectory(request), Reply::StorageDirectory(page)) => {
            storage_response(request.limit, page)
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

fn storage_response(limit: u32, page: wire::StoragePage) -> Result<Value, Problem> {
    storage_error(page.error())?;
    let rows: Vec<_> = page
        .rows
        .into_iter()
        .take(limit as usize)
        .filter(|entry| valid_storage_name(&entry.name))
        .map(|entry| json!({"name":entry.name,"bytes":entry.bytes,"directory":entry.directory}))
        .collect();
    let next = page
        .next
        .filter(|cursor| valid_storage_name(&cursor.name))
        .map(|cursor| json!({"bytes":cursor.bytes,"name":cursor.name}));
    Ok(json!({"partial":page.partial,"rows":rows,"next":next}))
}

fn storage_error(error: wire::StorageReadError) -> Result<(), Problem> {
    use http::StatusCode;
    use wire::StorageReadError;
    match error {
        StorageReadError::Unspecified => {}
        StorageReadError::DirectoryUnavailable => {
            return Err(Problem(
                StatusCode::NOT_FOUND,
                "storage_directory_unavailable",
                "This directory is no longer available.",
            ));
        }
        StorageReadError::Busy => return Err(Problem::LIMITED),
        StorageReadError::ReadFailed => {
            return Err(Problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "storage_read_failed",
                "Could not read this directory. Check the agent’s access and try again.",
            ));
        }
        StorageReadError::TimedOut => {
            return Err(Problem(
                StatusCode::GATEWAY_TIMEOUT,
                "storage_read_timed_out",
                "Reading this directory took too long. Try again.",
            ));
        }
    }
    Ok(())
}

/// Streams bounded listing and size batches for a fresh directory read.
pub async fn stream_storage(
    gateway: &Gateway,
    agent: Uuid,
    mount: String,
    directory: String,
    id: Uuid,
    sender: tokio::sync::mpsc::Sender<Value>,
) -> Result<Value, Problem> {
    let request = wire::ReadStorageDirectory {
        mount,
        directory,
        limit: STORAGE_PAGE_LIMIT,
        progressive: true,
        ..Default::default()
    };
    if !valid_storage_request(&request) {
        return Err(Problem(
            http::StatusCode::BAD_REQUEST,
            "invalid_storage_query",
            "Invalid storage path or page.",
        ));
    }
    let (mut pages, _read) = gateway.open_storage(agent, request)?;
    let mut partial = false;
    loop {
        let page = tokio::time::timeout(
            std::time::Duration::from_secs(STORAGE_READ_SECONDS + 5),
            pages.recv(),
        )
        .await
        .map_err(|_| Problem::UNAVAILABLE)?
        .ok_or(Problem::UNAVAILABLE)?;
        storage_error(page.error())?;
        partial |= page.partial;
        let rows: Vec<_> = page.rows.into_iter().filter(|entry| valid_storage_name(&entry.name))
            .map(|entry| json!({"name":entry.name,"bytes":(!page.listing || !entry.directory).then_some(entry.bytes),"directory":entry.directory}))
            .collect();
        sender
            .send(json!({"type":"storage.chunk","id":id,"data":{"rows":rows,"partial":partial}}))
            .await
            .map_err(|_| Problem::UNAVAILABLE)?;
        if page.done {
            return Ok(json!({"partial":partial}));
        }
    }
}
