//! Versioned monitoring commands and subscription requests.

use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    activity, alerts,
    charts::Query as ChartQuery,
    docker::{self, Action},
    uptime_settings,
};

pub const MAX_COMMAND_BYTES: usize = 160 * 1024;
pub const INVENTORY_SEARCH_CAPABILITY: &str = "inventory_search";

#[derive(Deserialize)]
pub struct Request<Local> {
    pub id: Uuid,
    #[serde(flatten)]
    pub command: Operation<Local>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum Operation<Local> {
    Monitoring(Command),
    Local(Local),
}

pub fn invalid_request() -> Value {
    json!({"type":"error","code":"invalid_request","message":"Expected a request with a UUID and a valid operation."})
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Subscribe {
        view: View,
    },
    WidgetSnapshot,
    AgentDataSnapshot,
    ClearAgentData {
        agent: Uuid,
    },
    AlertNotifications {
        after: Option<String>,
        agent: Option<Uuid>,
        search: Option<String>,
        source: Option<alerts::Source>,
        #[serde(default)]
        mark_seen: bool,
        include_servers: Option<bool>,
    },
    DockerCredentials,
    SaveDockerCredential {
        credential: crate::registry_credentials::CredentialInput,
        #[serde(default)]
        replace: bool,
    },
    RemoveDockerCredential {
        registry: String,
    },
    SaveDockerFavorite {
        agent: Uuid,
        favorite: bool,
    },
    ChartHistory(ChartQuery),
    ActivityHistory {
        agent: Uuid,
        query: activity::Query,
    },
    ReadStorage {
        agent: Uuid,
        mount: String,
        directory: String,
    },
    CancelStorage {
        request: Uuid,
    },
    HostProcesses {
        agent: Uuid,
        sort: docker::ProcessSort,
        page: u32,
        #[serde(default)]
        refresh: bool,
        search: Option<String>,
    },
    DockerInventory {
        agent: Uuid,
        kind: docker::Inventory,
        search: Option<String>,
        pagination: Option<docker::InventoryPage>,
        container: Option<String>,
    },
    PruneAgentData {
        agent: Uuid,
        keep_days: u32,
    },
    PruneDocker {
        agent: Uuid,
        options: docker::PruneOptions,
    },
    PrepareServer,
    AddServer {
        name: String,
    },
    SaveServer {
        agent: Uuid,
        name: String,
    },
    ReplaceEnrollmentToken {
        agent: Uuid,
    },
    UpdateServer {
        agent: Uuid,
        name: String,
        enabled: bool,
        priority: Option<i32>,
    },
    RemoveServer {
        agent: Uuid,
    },
    SaveProbe(Box<ProbeEdit>),
    SetProbeEnabled {
        probe: Uuid,
        enabled: bool,
    },
    SetProbesEnabled {
        probes: Vec<Uuid>,
        enabled: bool,
    },
    UptimeDockerTargets {
        agent: Uuid,
    },
    UptimeChart {
        probe: Uuid,
        range: crate::uptime_history::Range,
    },
    UptimeEvents {
        probe: Option<Uuid>,
        before: Option<crate::uptime_history::EventCursor>,
    },
    ClearUptimeEvents {
        probe: Option<Uuid>,
    },
    RemoveProbe {
        probe: Uuid,
    },
    AlertSettings,
    SaveAlertSettings {
        settings: alerts::Settings,
    },
    Vulnerabilities {
        agent: Uuid,
        scope: crate::vulnerabilities::Scope,
        page: Option<u32>,
        search: Option<String>,
        target: Option<String>,
    },
    SetVulnerabilityChecks {
        agent: Uuid,
        enabled: bool,
    },
    ScanVulnerabilities {
        agent: Uuid,
    },
    TimeZones,
    SaveAutoUpdates {
        agent: Uuid,
        settings: docker::AutoUpdates,
    },
    OpenLogs {
        agent: Uuid,
        container: String,
        stream: Uuid,
    },
    CloseLogs {
        stream: Uuid,
    },
    PullImage {
        agent: Uuid,
        image: String,
        tag: String,
    },
    OperationStatus {
        ids: Vec<Uuid>,
    },
    WatchOperation {
        operation: Uuid,
    },
    CloseOperation {
        operation: Uuid,
    },
    ContainerAction {
        agent: Uuid,
        container: String,
        action: Action,
    },
}

impl Command {
    pub fn prune_request(self, id: Uuid) -> Option<crate::protocol::DockerPrune> {
        match self {
            Self::PruneDocker { options, .. } => options.request(id),
            Self::ClearAgentData { .. } => Some(crate::protocol::DockerPrune {
                request_id: id.to_string(),
                clear_agent_data: true,
                ..Default::default()
            }),
            Self::PruneAgentData { keep_days, .. }
                if docker::HISTORY_KEEP_DAYS.contains(&keep_days) =>
            {
                Some(crate::protocol::DockerPrune {
                    request_id: id.to_string(),
                    history_keep_days: Some(keep_days),
                    ..Default::default()
                })
            }
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Subscribe { .. } => "subscribe",
            Self::WidgetSnapshot => "widget_snapshot",
            Self::AgentDataSnapshot => "agent_data_snapshot",
            Self::ClearAgentData { .. } => "clear_agent_data",
            Self::AlertNotifications { .. } => "alert_notifications",
            Self::DockerCredentials => "docker_credentials",
            Self::SaveDockerCredential { .. } => "save_docker_credential",
            Self::RemoveDockerCredential { .. } => "remove_docker_credential",
            Self::SaveDockerFavorite { .. } => "save_docker_favorite",
            Self::ChartHistory(_) => "chart_history",
            Self::ActivityHistory { .. } => "activity_history",
            Self::ReadStorage { .. } => "read_storage",
            Self::CancelStorage { .. } => "cancel_storage",
            Self::HostProcesses { .. } => "host_processes",
            Self::DockerInventory { .. } => "docker_inventory",
            Self::PruneAgentData { .. } => "prune_agent_data",
            Self::PruneDocker { .. } => "prune_docker",
            Self::PrepareServer => "prepare_server",
            Self::AddServer { .. } => "add_server",
            Self::SaveServer { .. } => "save_server",
            Self::ReplaceEnrollmentToken { .. } => "replace_enrollment_token",
            Self::UpdateServer { .. } => "update_server",
            Self::RemoveServer { .. } => "remove_server",
            Self::SaveProbe(_) => "save_probe",
            Self::SetProbeEnabled { .. } => "set_probe_enabled",
            Self::SetProbesEnabled { .. } => "set_probes_enabled",
            Self::UptimeDockerTargets { .. } => "uptime_docker_targets",
            Self::UptimeChart { .. } => "uptime_chart",
            Self::UptimeEvents { .. } => "uptime_events",
            Self::ClearUptimeEvents { .. } => "clear_uptime_events",
            Self::RemoveProbe { .. } => "remove_probe",
            Self::AlertSettings => "alert_settings",
            Self::SaveAlertSettings { .. } => "save_alert_settings",
            Self::Vulnerabilities { .. } => "vulnerabilities",
            Self::SetVulnerabilityChecks { .. } => "set_vulnerability_checks",
            Self::ScanVulnerabilities { .. } => "scan_vulnerabilities",
            Self::TimeZones => "time_zones",
            Self::SaveAutoUpdates { .. } => "save_auto_updates",
            Self::OpenLogs { .. } => "open_logs",
            Self::CloseLogs { .. } => "close_logs",
            Self::PullImage { .. } => "pull_image",
            Self::OperationStatus { .. } => "operation_status",
            Self::WatchOperation { .. } => "watch_operation",
            Self::CloseOperation { .. } => "close_operation",
            Self::ContainerAction { .. } => "container_action",
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeServer {
    pub agent: Option<Uuid>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeEdit {
    pub probe: Option<Uuid>,
    pub server: Option<ProbeServer>,
    pub name: String,
    pub target: String,
    pub interval_seconds: i32,
    pub enabled: bool,
    pub settings: Option<uptime_settings::Settings>,
    pub maintenance: Option<bool>,
}

#[derive(Deserialize, PartialEq)]
#[serde(tag = "page", rename_all = "snake_case", deny_unknown_fields)]
pub enum View {
    Overview,
    Servers {
        agent: Option<Uuid>,
        interface: Option<String>,
        probe: Option<Uuid>,
        list: Option<ServerList>,
        #[serde(default)]
        charts: bool,
    },
    Docker {
        agent: Option<Uuid>,
    },
    Containers {
        agent: Option<Uuid>,
        container: Option<String>,
    },
    ContainerLogs {
        agent: Option<Uuid>,
        container: String,
    },
    Uptime {
        probe: Option<Uuid>,
    },
    Alerts {
        agent: Option<Uuid>,
        #[serde(default)]
        list: alerts::Filters,
    },
    Account,
    Settings,
    Plans,
}

pub const SERVER_PAGE_SIZE: usize = 10;

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerList {
    pub search: Option<String>,
    pub status: Option<ServerStatus>,
    pub after: Option<String>,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ServerStatus {
    Online,
    Offline,
    Paused,
    Pending,
}

pub fn reply(id: Uuid, result: Result<Value, (&str, &str)>) -> Value {
    match result {
        Ok(data) => json!({"type":"reply","id":id,"ok":true,"data":data}),
        Err((code, message)) => {
            json!({"type":"reply","id":id,"ok":false,"code":code,"message":message})
        }
    }
}

pub fn release_operation(operations: &mut Vec<Uuid>, event: &Value) {
    if event["type"] != "operation.end" {
        return;
    }
    if let Some(id) = event["operation"]
        .as_str()
        .and_then(|id| Uuid::parse_str(id).ok())
    {
        operations.retain(|operation| *operation != id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn operation_end_releases_the_subscription() {
        let id = Uuid::new_v4();
        let mut operations = vec![id];
        release_operation(
            &mut operations,
            &json!({"type":"operation.chunk","operation":id,"text":"line"}),
        );
        assert_eq!(operations, vec![id]);
        release_operation(
            &mut operations,
            &json!({"type":"operation.end","operation":id,"state":"succeeded","message":null}),
        );
        assert!(operations.is_empty());
    }
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    #[derive(Deserialize)]
    #[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
    enum Local {
        LocalSettings { enabled: bool },
    }

    #[test]
    fn history_pruning_is_separate_from_legacy_docker_requests() {
        let id = Uuid::new_v4();
        let parse = |mut payload: Value| {
            payload["id"] = json!(id);
            payload["agent"] = json!(id);
            let request: Request<Local> = serde_json::from_value(payload).unwrap();
            let Operation::Monitoring(command) = request.command else {
                panic!()
            };
            command.prune_request(id)
        };
        let legacy = parse(json!({"op":"prune_docker","options":{"images":true}})).unwrap();
        assert!(legacy.images && legacy.history_keep_days.is_none() && !legacy.clear_agent_data);
        let clear = parse(json!({"op":"clear_agent_data"})).unwrap();
        assert_eq!(
            clear,
            crate::protocol::DockerPrune {
                request_id: id.to_string(),
                clear_agent_data: true,
                ..Default::default()
            }
        );
        assert!(
            serde_json::from_value::<Request<Local>>(json!({
                "id":id,"agent":id,"op":"prune_agent_data"
            }))
            .is_err()
        );
        let reply = crate::docker::prune_response(crate::protocol::DockerPruneResult {
            steps: vec![crate::protocol::DockerPruneStep {
                resource: "images".into(),
                completed: true,
                removed: true,
                ..Default::default()
            }],
            ..Default::default()
        });
        assert_eq!(
            reply,
            json!({"rejection":null,"steps":[{"resource":"images","completed":true,
            "removed":true,"reclaimed_bytes":0,"storage_reduction_bytes":null}]})
        );
        for days in [0, 2, 365] {
            assert!(parse(json!({"op":"prune_agent_data","keep_days":days})).is_none());
        }
        let history = parse(json!({"op":"prune_agent_data","keep_days":7})).unwrap();
        assert_eq!(
            history,
            crate::protocol::DockerPrune {
                request_id: id.to_string(),
                history_keep_days: Some(7),
                ..Default::default()
            }
        );
    }

    #[test]
    fn uptime_event_pagination_preserves_existing_subscription_and_clear_commands() {
        let id = Uuid::nil();
        let legacy = serde_json::from_value::<Request<Local>>(json!({
            "id": id, "op": "subscribe", "view": {"page": "uptime", "probe": id}
        }))
        .unwrap();
        assert!(
            matches!(legacy.command, Operation::Monitoring(Command::Subscribe { view: View::Uptime { probe: Some(probe) } }) if probe == id)
        );
        let clear = serde_json::from_value::<Request<Local>>(
            json!({"id": id, "op": "clear_uptime_events"}),
        )
        .unwrap();
        assert!(matches!(
            clear.command,
            Operation::Monitoring(Command::ClearUptimeEvents { probe: None })
        ));
        let page = serde_json::from_value::<Request<Local>>(json!({
            "id": id, "op": "uptime_events", "probe": id,
            "before": {"observed_at": "2026-01-02T00:00:00.123Z", "probe": id}
        }))
        .unwrap();
        assert!(
            matches!(page.command, Operation::Monitoring(Command::UptimeEvents { probe: Some(probe), before: Some(cursor) }) if probe == id && cursor.probe == id)
        );
    }

    #[test]
    fn reads_command_tags_defaults_and_backend_extensions() {
        let id = Uuid::nil();
        let request = |command: &str| {
            serde_json::from_str::<Request<Local>>(&format!(r#"{{"id":"{id}",{command}}}"#))
        };
        let process = request(&format!(
            r#""op":"host_processes","agent":"{id}","sort":"cpu","page":1"#
        ))
        .unwrap();
        assert!(matches!(
            process.command,
            Operation::Monitoring(Command::HostProcesses {
                refresh: false,
                search: None,
                ..
            })
        ));
        let images = request(&format!(
            r#""op":"docker_inventory","agent":"{id}","kind":"images""#
        ))
        .unwrap();
        assert!(matches!(
            images.command,
            Operation::Monitoring(Command::DockerInventory {
                kind: docker::Inventory::Images,
                search: None,
                pagination: None,
                container: None,
                ..
            })
        ));
        assert!(matches!(
            request(r#""op":"local_settings","enabled":true"#)
                .unwrap()
                .command,
            Operation::Local(Local::LocalSettings { enabled: true })
        ));
        assert!(
            request(&format!(
                r#""op":"save_docker_favorite","agent":"{id}","favorite":false,"unexpected":true"#
            ))
            .is_err()
        );
        assert!(request(r#""op":"subscribe","view":{"page":"docker","unexpected":true}"#).is_err());
    }

    #[test]
    fn chart_history_accepts_a_single_series_and_keeps_legacy_requests() {
        let id = Uuid::nil();
        let legacy = json!({"id":id,"op":"chart_history","agent":id,"range":"1h"});
        let request: Request<Local> = serde_json::from_value(legacy.clone()).unwrap();
        assert!(matches!(
            request.command,
            Operation::Monitoring(Command::ChartHistory(ChartQuery {
                chart: None,
                progress: false,
                end: None,
                ..
            }))
        ));

        let mut scoped = legacy;
        scoped["chart"] = json!({"series":"docker_disk_io"});
        scoped["end"] = json!(60_000);
        let request: Request<Local> = serde_json::from_value(scoped).unwrap();
        let Operation::Monitoring(Command::ChartHistory(query)) = request.command else {
            panic!("expected a chart history request");
        };
        use crate::charts::{Fields, Series};
        assert_eq!(query.chart.as_ref().unwrap().series, Series::DockerDiskIo);
        let now = chrono::DateTime::from_timestamp_millis(65_000).unwrap();
        assert!(query.window(now, Fields::Host).is_none());
        assert_eq!(query.window(now, Fields::Docker).unwrap().end, 60_000);
    }

    #[test]
    fn process_rankings_accept_progress_for_history_charts() {
        let id = Uuid::nil();
        let request: Request<Local> = serde_json::from_value(json!({
            "id": id, "op": "chart_history", "agent": id, "range": "1h",
            "progress": true, "chart": {"series": "cpu", "statistics": true, "process_rankings": true}
        })).unwrap();
        let Operation::Monitoring(Command::ChartHistory(query)) = request.command else {
            panic!("expected a chart history request");
        };
        assert!(
            query
                .window(chrono::Utc::now(), crate::charts::Fields::Host)
                .is_some()
        );
    }
}
