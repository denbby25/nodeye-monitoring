use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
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
pub const STORAGE_CACHE_SECONDS: u64 = 5 * 60;

fn valid_storage_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && name.len() <= 255 && !name.contains(['/', '\0'])
}

fn valid_storage_path(mount: &str, directory: &str) -> bool {
    !mount.is_empty()
        && mount.len() <= 4096
        && !mount.contains('\0')
        && directory.len() <= 4096
        && (directory.is_empty() || directory.split('/').all(valid_storage_name))
}

pub fn validate_storage_path(mount: &str, directory: &str) -> Result<(), Problem> {
    if valid_storage_path(mount, directory) {
        Ok(())
    } else {
        Err(Problem(
            http::StatusCode::BAD_REQUEST,
            "invalid_storage_query",
            "Invalid storage path or page.",
        ))
    }
}

pub fn valid_storage_request(request: &wire::ReadStorageDirectory) -> bool {
    valid_storage_path(&request.mount, &request.directory)
        && (1..=STORAGE_PAGE_LIMIT).contains(&request.limit)
        && request
            .after
            .as_ref()
            .is_none_or(|cursor| valid_storage_name(&cursor.name))
}

pub const CONNECTION_LIMIT: usize = 40;

pub fn connection_page_size(q: &wire::ReadNetworkConnections) -> usize {
    q.limit
        .map_or(CONNECTION_LIMIT, |n| n as usize)
        .clamp(1, CONNECTION_LIMIT)
}

pub fn valid_connections_request(q: &wire::ReadNetworkConnections) -> bool {
    matches!(q.seconds, 300 | 3600 | 86400 | 604800)
        && q.limit
            .is_none_or(|n| (1..=CONNECTION_LIMIT as u32).contains(&n))
        && q.group_revision
            .is_none_or(|r| r > 0 && !q.grouped && q.after.is_none())
        && matches!(q.direction.as_str(), "" | "inbound" | "outbound")
        && matches!(
            q.status.as_str(),
            "" | "pending"
                | "established"
                | "failed"
                | "timed_out"
                | "closed"
                | "replied"
                | "unreplied"
        )
        && q.search.chars().count() <= 256
        && q.before.is_none_or(|b| b > 0)
        && q.after.is_none_or(|a| a >= 0)
        && !(q.before.is_some() && q.after.is_some())
}

pub const SERVER_EVENT_LIMIT: usize = 40;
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
    ProcessStatistics {
        metric: StatisticMetric,
        start: i64,
        end: i64,
        by_peak: bool,
    },
    AgentData,
    DockerEvents,
    NetworkConnections {
        seconds: u32,
        limit: Option<u32>,
        #[serde(default)]
        grouped: bool,
        group_revision: Option<i64>,
        #[serde(default)]
        direction: String,
        #[serde(default)]
        status: String,
        #[serde(default)]
        search: String,
        before: Option<i64>,
        after: Option<i64>,
    },
    ServerEvents {
        #[serde(default)]
        search: String,
        #[serde(default)]
        category: String,
        before: Option<(i64, i64)>,
    },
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

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatisticMetric {
    Cpu,
    Memory,
    DiskRead,
    DiskWrite,
    Receive,
    Transmit,
}

/// Cached summaries have their own contract. Keep legacy activity replies unchanged.
pub fn agent_data_snapshot(data: wire::AgentData) -> Value {
    let usage = |db: wire::DatabaseUsage| {
        json!({
            "used_bytes": db.used_bytes, "allocated_bytes": db.allocated_bytes, "rows": db.rows
        })
    };
    json!({
        "metrics": data.metrics.map(usage),
        "events": data.events.map(usage),
        "connections": data.connections.map(usage),
        "chart_rows": data.chart_rows,
        "process_samples": data.process_samples,
        "process_spans": data.process_spans,
        "docker_events": data.docker_events,
    })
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
                ..Default::default()
            })
        }
        Query::ProcessStatistics {
            metric,
            start,
            end,
            by_peak,
        } => {
            if start <= 0
                || end <= start
                || end - start > MAX_PROCESS_WINDOW_MILLIS
                || end > Utc::now().timestamp_millis() + 60_000
            {
                return Err(Problem(
                    http::StatusCode::BAD_REQUEST,
                    "invalid_process_window",
                    "Invalid process time range.",
                ));
            }
            Read::ProcessPeaks(wire::ReadProcessPeaks {
                start_millis: start,
                end_millis: end,
                statistics: true,
                by_peak,
                metric: match metric {
                    StatisticMetric::Cpu => wire::ProcessSort::Cpu,
                    StatisticMetric::Memory => wire::ProcessSort::Memory,
                    StatisticMetric::DiskRead => wire::ProcessSort::DiskRead,
                    StatisticMetric::DiskWrite => wire::ProcessSort::DiskWrite,
                    StatisticMetric::Receive => wire::ProcessSort::Receive,
                    StatisticMetric::Transmit => wire::ProcessSort::Transmit,
                }
                .into(),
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
        Query::NetworkConnections {
            seconds,
            limit,
            grouped,
            group_revision,
            direction,
            status,
            search,
            before,
            after,
        } => {
            let request = wire::ReadNetworkConnections {
                seconds,
                limit,
                grouped,
                group_revision,
                direction,
                status,
                search,
                before,
                after,
            };
            if !valid_connections_request(&request) {
                return Err(Problem(
                    http::StatusCode::BAD_REQUEST,
                    "invalid_connections_query",
                    "Invalid connection filters or cursor.",
                ));
            }
            Read::NetworkConnections(request)
        }
        Query::ServerEvents {
            search,
            category,
            before,
        } => {
            if search.chars().count() > 256
                || category.len() > 64
                || before.is_some_and(|(ts, id)| ts <= 0 || id <= 0)
            {
                return Err(Problem(
                    http::StatusCode::BAD_REQUEST,
                    "invalid_event_query",
                    "Invalid event search or cursor.",
                ));
            }
            let (before_millis, before_id) = before.unwrap_or_default();
            Read::ServerEvents(wire::ReadServerEvents {
                search,
                category,
                before_millis,
                before_id,
            })
        }
        Query::AgentData => Read::AgentData(wire::ReadAgentData {}),
        Query::DockerEvents => Read::DockerEvents(wire::ReadDockerEvents {}),
    };
    let reply = gateway.read_activity(agent, query.clone()).await?;
    match (query, reply) {
        (Read::AgentData(_), Reply::AgentData(data)) => {
            let usage =
                |db: wire::DatabaseUsage| json!({"used_bytes":db.used_bytes,"rows":db.rows});
            Ok(json!({
                "metrics": data.metrics.map(usage),
                "events": data.events.map(usage),
                "connections": data.connections.map(usage),
                "chart_rows":data.chart_rows,
                "process_samples":data.process_samples,
                "process_spans":data.process_spans,
                "docker_events":data.docker_events,
                "history_days":data.history_days,
            }))
        }
        (Read::ProcessPeaks(request), Reply::ProcessPeaks(peaks)) if request.statistics => {
            Ok(json!({
                "processes":peaks.rows.into_iter().take(PROCESS_LIMIT).filter_map(|row|{
                    let peak = row.peak?;
                    let at = row.peak_at_millis?;
                    (row.value.is_finite() && row.value >= 0.0 && peak.is_finite() && peak>0.0 &&
                        (request.start_millis..request.end_millis).contains(&at)).then(||json!({
                        "pid":row.pid,"name":row.name,"average":row.value,"peak":peak,"peak_at":at
                    }))
                }).collect::<Vec<_>>()
            }))
        }
        (Read::ProcessPeaks(_), Reply::ProcessPeaks(peaks)) => Ok(json!({
            "processes": peaks.rows.into_iter().take(PROCESS_LIMIT)
                .filter(|row| row.value.is_finite() && row.value > 0.0)
                .map(|row| json!({"pid": row.pid, "name":row.name,"value":row.value}))
                .collect::<Vec<_>>()
        })),
        (Read::StorageDirectory(request), Reply::StorageDirectory(page)) => {
            storage_response(request.limit, page)
        }
        (Read::NetworkConnections(request), Reply::NetworkConnections(mut page)) => {
            let error = match page.collection() {
                wire::ConnectionCollection::Active => None,
                wire::ConnectionCollection::PermissionDenied => {
                    Some("Grant the agent NET_ADMIN to monitor connections.")
                }
                wire::ConnectionCollection::Disabled => {
                    Some("Enable host network monitoring on the agent.")
                }
                wire::ConnectionCollection::Unavailable => Some(
                    "Connection monitoring is unavailable. Check Linux conntrack on the agent.",
                ),
            };
            // Older agents can return a larger page. Continue from the last
            // delivered row, including when the original page was final.
            let size = connection_page_size(&request);
            if page.rows.len() > size {
                page.more = true;
                page.reset |= request.after.is_some();
                page.rows.truncate(size);
            }
            page.removed.truncate(CONNECTION_LIMIT);
            let next = page
                .rows
                .last()
                .filter(|_| page.more)
                .map(|row| row.revision);
            Ok(json!({
                "connections": page.rows, "next": next, "revision": page.revision,
                "floor":page.floor, "reset":page.reset,"removed":page.removed,"error":error
            }))
        }
        (Read::ServerEvents(_), Reply::ServerEvents(page)) => {
            let rows: Vec<_> = page.rows.into_iter().take(SERVER_EVENT_LIMIT).collect();
            let next = rows
                .last()
                .filter(|_| page.more)
                .map(|e| (e.observed_at_millis, e.id));
            Ok(json!({
                "events":rows.into_iter().map(|e|{
                    let mut row=json!({
                        "id":e.id,"observed_at":e.observed_at_millis,"category":e.category,
                        "level":e.level,"service":e.service,"message":e.message,
                        "occurrences":e.occurrences
                    });
                    if !e.ip.is_empty(){row["ip"]=json!(e.ip);}
                    row
                }).collect::<Vec<_>>(),
                "next":next, "collecting":page.collecting,
                "review":{"failed_logins":page.failed_logins,"blocked_ips":page.blocked_ips,
                    "last_login_ip":(!page.last_login_ip.is_empty()).then_some(page.last_login_ip),
                    "retention_days":page.retention_days,"passwords_disabled":page.passwords_disabled,
                    "root_disabled":page.root_disabled,"keys_enabled":page.keys_enabled,
                    "empty_passwords_disabled":page.empty_passwords_disabled,
                    "ssh_hardening":page.ssh_hardening}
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

#[derive(Clone, Deserialize, Serialize)]
struct StorageRow {
    name: String,
    bytes: Option<u64>,
    directory: bool,
}

/// A completed directory listing with all its measured folder sizes.
#[derive(Deserialize, Serialize)]
pub struct StorageSnapshot {
    rows: Vec<StorageRow>,
}

impl StorageSnapshot {
    /// Replays the listing before the measured sizes in bounded batches.
    pub async fn replay(
        &self,
        id: Uuid,
        sender: &tokio::sync::mpsc::Sender<Value>,
    ) -> Result<(), Problem> {
        let limit = STORAGE_PAGE_LIMIT as usize;
        for batch in self.rows.chunks(limit) {
            let listing = batch
                .iter()
                .map(|row| StorageRow {
                    name: row.name.clone(),
                    bytes: if row.directory { None } else { row.bytes },
                    directory: row.directory,
                })
                .collect::<Vec<_>>();
            send_storage_chunk(sender, id, &listing, false).await?;
        }
        let mut measured = Vec::with_capacity(limit);
        for row in self.rows.iter().filter(|row| row.directory) {
            measured.push(row.clone());
            if measured.len() == limit {
                send_storage_chunk(sender, id, &measured, false).await?;
                measured.clear();
            }
        }
        if !measured.is_empty() {
            send_storage_chunk(sender, id, &measured, false).await?;
        }
        Ok(())
    }
}

pub struct StorageScan {
    pub partial: bool,
    /// Only successful, fully measured listings can be cached.
    pub snapshot: Option<StorageSnapshot>,
}

async fn send_storage_chunk(
    sender: &tokio::sync::mpsc::Sender<Value>,
    id: Uuid,
    rows: &[StorageRow],
    partial: bool,
) -> Result<(), Problem> {
    sender
        .send(json!({"type":"storage.chunk","id":id,"data":{"rows":rows,"partial":partial}}))
        .await
        .map_err(|_| Problem::UNAVAILABLE)
}

/// Streams bounded listing and size batches for a fresh directory read and
/// retains the final complete rows for the backend's short-lived cache.
pub async fn stream_storage(
    gateway: &Gateway,
    agent: Uuid,
    mount: String,
    directory: String,
    id: Uuid,
    sender: tokio::sync::mpsc::Sender<Value>,
) -> Result<StorageScan, Problem> {
    stream_storage_read(gateway, agent, mount, directory, id, sender, true).await
}

/// Streams a fresh directory read without retaining its rows for caching.
pub async fn stream_storage_uncached(
    gateway: &Gateway,
    agent: Uuid,
    mount: String,
    directory: String,
    id: Uuid,
    sender: tokio::sync::mpsc::Sender<Value>,
) -> Result<bool, Problem> {
    Ok(
        stream_storage_read(gateway, agent, mount, directory, id, sender, false)
            .await?
            .partial,
    )
}

async fn stream_storage_read(
    gateway: &Gateway,
    agent: Uuid,
    mount: String,
    directory: String,
    id: Uuid,
    sender: tokio::sync::mpsc::Sender<Value>,
    collect_snapshot: bool,
) -> Result<StorageScan, Problem> {
    validate_storage_path(&mount, &directory)?;
    let request = wire::ReadStorageDirectory {
        mount,
        directory,
        limit: STORAGE_PAGE_LIMIT,
        progressive: true,
        ..Default::default()
    };
    let (mut pages, _read) = gateway.open_storage(agent, request)?;
    let mut partial = false;
    let mut collected = collect_snapshot.then(BTreeMap::new);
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
        let rows: Vec<_> = page
            .rows
            .into_iter()
            .filter(|entry| valid_storage_name(&entry.name))
            .map(|entry| StorageRow {
                name: entry.name,
                bytes: (!page.listing || !entry.directory).then_some(entry.bytes),
                directory: entry.directory,
            })
            .collect();
        if partial {
            collected = None;
        }
        if let Some(collected) = &mut collected {
            for row in &rows {
                collected.insert(row.name.clone(), row.clone());
            }
        }
        send_storage_chunk(&sender, id, &rows, partial).await?;
        if page.done {
            let snapshot = collected.and_then(|rows| {
                let rows = rows.into_values().collect::<Vec<_>>();
                rows.iter()
                    .all(|row| row.bytes.is_some())
                    .then_some(StorageSnapshot { rows })
            });
            return Ok(StorageScan { partial, snapshot });
        }
    }
}
