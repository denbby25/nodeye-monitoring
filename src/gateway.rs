//! Bounded agent sessions, live samples, and command request routing.

mod activity;
mod vulnerabilities;
pub use vulnerabilities::CHECKS_DISABLED;
pub mod traffic;

pub type LiveOwner = Arc<dyn Fn() -> bool + Send + Sync>;

use traffic::GrpcTraffic;
pub use traffic::{AgentResponseStream, GrpcTrafficTotals};

use crate::telemetry::{inventory, metric_data, when};

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};

use http::StatusCode;
use prost_types::Timestamp;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot, watch};
use tonic::Status;
use uuid::Uuid;

use crate::{
    charts::{Fields, MAX_PARALLEL_DOCKER_HISTORY_READS, MAX_PARALLEL_HISTORY_READS},
    operation_stream,
    protocol::{self as wire, ServerFrame, server_frame::Payload as ServerPayload},
};

#[derive(Debug)]
pub struct Problem(pub StatusCode, pub &'static str, pub &'static str);

impl Problem {
    pub const LIMITED: Self = Self(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "Too many requests. Try again shortly.",
    );
    pub const UNAVAILABLE: Self = Self(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        "The service is temporarily unavailable.",
    );
    pub const OFFLINE: Self = Self(
        StatusCode::CONFLICT,
        "agent_offline",
        "The agent is offline or busy.",
    );
}

const AGENT_DATA_UPGRADE: Problem = Problem(
    StatusCode::CONFLICT,
    "agent_upgrade_required",
    "Update the agent to manage agent data.",
);

pub const OUTCOME_UNKNOWN: Problem = Problem(
    StatusCode::SERVICE_UNAVAILABLE,
    "prune_outcome_unknown",
    "The agent did not confirm the prune result. Check Docker inventory before trying again.",
);

pub const IN_PROGRESS: Problem = Problem(
    StatusCode::CONFLICT,
    "prune_in_progress",
    "Docker pruning is already in progress on this server.",
);

const MAX_HISTORY_SAMPLES: usize = 120;
const HISTORY_PROGRESS_BATCH: usize = 8;
const HISTORY_PROGRESS_INTERVAL: Duration = Duration::from_millis(100);
const HISTORY_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Default)]
pub struct Gateway {
    live_owner: Option<LiveOwner>,
    latest_only: bool,
    agents: Mutex<HashMap<Uuid, Link>>,
    logs: Mutex<HashMap<(Uuid, Uuid), mpsc::Sender<Value>>>,
    operation_streams: operation_stream::OperationStreams,
    image_checks: Mutex<HashMap<(Uuid, Uuid), oneshot::Sender<wire::ImageCheckResult>>>,
    vulnerability_scans: Mutex<HashMap<Uuid, vulnerabilities::PendingScan>>,
}

struct PendingHistory {
    sender: mpsc::Sender<wire::MetricHistoryChunk>,
    remaining_chunks: usize,
    parallel: bool,
}

struct HistoryRead<'a> {
    gateway: &'a Gateway,
    agent: Uuid,
    id: Uuid,
}

impl Drop for HistoryRead<'_> {
    fn drop(&mut self) {
        self.gateway.finish_history(self.agent, self.id);
    }
}

struct Link {
    commands: mpsc::Sender<Result<ServerFrame, Status>>,
    cancelled: watch::Sender<bool>,
    traffic: Arc<GrpcTraffic>,
    controls: bool,
    recreate: bool,
    recreate_local: bool,
    registry_credentials: bool,
    remove_containers: bool,
    history: bool,
    history_series: bool,
    chart_statistics: bool,
    process_chart_rankings: bool,
    parallel_history: bool,
    parallel_docker_history: bool,
    history_requests: HashMap<Uuid, PendingHistory>,
    agent_data: bool,
    agent_data_snapshot: bool,
    prune: bool,
    image_checks: bool,
    vulnerability_scan: bool,
    targeted_vulnerability_scan: bool,
    uptime: bool,
    uptime_push_url: Option<String>,
    host_processes: bool,
    process_name_sort: bool,
    process_reads: Arc<tokio::sync::Mutex<()>>,
    process_request: Option<(Uuid, oneshot::Sender<wire::HostProcessPage>)>,
    connections_revision: Option<i64>,
    connection_history: bool,
    connection_events: bool,
    server_events: bool,
    server_events_revision: Option<i64>,
    activity_history: bool,
    storage_directory: bool,
    progressive_storage: bool,
    storage_request: Option<(Uuid, mpsc::Sender<wire::StoragePage>)>,
    activity_request: Option<(Uuid, oneshot::Sender<wire::ActivityHistory>)>,
    active_prune: Option<(Uuid, oneshot::Sender<wire::DockerPruneResult>)>,
    samples: VecDeque<Arc<Value>>,
    inventory: Option<Arc<LiveInventory>>,
}

pub struct LiveInventory {
    pub data: Value,
    pub resource_revision: Uuid,
}

impl Link {
    fn history_concurrency(&self, fields: Fields) -> usize {
        if !self.history || !self.history_series || *self.cancelled.borrow() {
            return 1;
        }
        match fields {
            Fields::Host if self.parallel_history => MAX_PARALLEL_HISTORY_READS,
            Fields::Docker | Fields::MobileDocker if self.parallel_docker_history => {
                MAX_PARALLEL_DOCKER_HISTORY_READS
            }
            _ => 1,
        }
    }

    fn docker_available(&self) -> bool {
        self.samples
            .back()
            .is_some_and(|sample| sample["docker_available"] == true)
    }

    fn inventory(&self) -> Option<&Arc<LiveInventory>> {
        (self.docker_available() && !*self.cancelled.borrow())
            .then_some(self.inventory.as_ref())
            .flatten()
    }
}

impl Gateway {
    pub fn hosted(live_owner: Option<LiveOwner>) -> Self {
        Self {
            live_owner,
            latest_only: true,
            ..Self::default()
        }
    }

    fn require_live_owner(&self) -> Result<(), Problem> {
        if self.live_owner.as_ref().is_some_and(|valid| !valid()) {
            return Err(Problem::UNAVAILABLE);
        }
        Ok(())
    }

    pub fn register(
        &self,
        agent: Uuid,
        hello: &wire::AgentHello,
        commands: mpsc::Sender<Result<ServerFrame, Status>>,
        cancelled: watch::Sender<bool>,
        traffic: Arc<GrpcTraffic>,
    ) -> Result<(), Status> {
        let mut agents = self.agents.lock().expect("agent registry");
        if agents.contains_key(&agent) {
            return Err(Status::already_exists(
                "this enrollment already has an active connection",
            ));
        }
        agents.insert(
            agent,
            Link {
                commands,
                cancelled,
                traffic,
                controls: hello
                    .capabilities
                    .contains(&(wire::Capability::ContainerLifecycle as i32)),
                recreate: hello
                    .capabilities
                    .contains(&(wire::Capability::ContainerRecreate as i32)),
                recreate_local: hello
                    .capabilities
                    .contains(&(wire::Capability::ContainerRecreateLocal as i32)),
                registry_credentials: hello
                    .capabilities
                    .contains(&(wire::Capability::RegistryCredentials as i32)),
                remove_containers: hello
                    .capabilities
                    .contains(&(wire::Capability::ContainerRemove as i32)),
                history: hello
                    .capabilities
                    .contains(&(wire::Capability::MetricHistory as i32)),
                history_series: hello
                    .capabilities
                    .contains(&(wire::Capability::MetricHistorySeries as i32)),
                chart_statistics: hello
                    .capabilities
                    .contains(&(wire::Capability::ChartStatistics as i32)),
                process_chart_rankings: hello
                    .capabilities
                    .contains(&(wire::Capability::ProcessChartRankings as i32)),
                parallel_history: hello
                    .capabilities
                    .contains(&(wire::Capability::ParallelMetricHistory as i32)),
                parallel_docker_history: hello
                    .capabilities
                    .contains(&(wire::Capability::ParallelDockerMetricHistory as i32)),
                history_requests: HashMap::new(),
                agent_data_snapshot: hello
                    .capabilities
                    .contains(&(wire::Capability::AgentDataSnapshot as i32)),
                agent_data: hello
                    .capabilities
                    .contains(&(wire::Capability::AgentData as i32))
                    && hello
                        .capabilities
                        .contains(&(wire::Capability::DockerPruneJournal as i32)),
                prune: hello
                    .capabilities
                    .contains(&(wire::Capability::DockerPrune as i32)),
                image_checks: hello
                    .capabilities
                    .contains(&(wire::Capability::ImageUpdateCheck as i32)),
                vulnerability_scan: hello
                    .capabilities
                    .contains(&(wire::Capability::VulnerabilityScan as i32)),
                targeted_vulnerability_scan: hello
                    .capabilities
                    .contains(&(wire::Capability::TargetedVulnerabilityScan as i32)),
                uptime: hello
                    .capabilities
                    .contains(&(wire::Capability::Uptime as i32)),
                uptime_push_url: hello
                    .uptime_push_url
                    .as_ref()
                    .filter(|url| crate::uptime_settings::valid_push_url(url))
                    .cloned(),
                host_processes: hello
                    .capabilities
                    .contains(&(wire::Capability::HostProcesses as i32)),
                process_name_sort: hello
                    .capabilities
                    .contains(&(wire::Capability::HostProcessNameSort as i32)),
                process_reads: Default::default(),
                process_request: None,
                storage_directory: hello
                    .capabilities
                    .contains(&(wire::Capability::StorageDirectory as i32)),
                progressive_storage: hello
                    .capabilities
                    .contains(&(wire::Capability::ProgressiveStorage as i32)),
                connections_revision: hello
                    .capabilities
                    .contains(&(wire::Capability::NetworkConnections as i32))
                    .then_some(0),
                connection_events: hello
                    .capabilities
                    .contains(&(wire::Capability::ConnectionEvents as i32)),
                connection_history: hello
                    .capabilities
                    .contains(&(wire::Capability::ConnectionHistory as i32)),
                server_events_revision: None,
                server_events: hello
                    .capabilities
                    .contains(&(wire::Capability::ServerEvents as i32)),
                activity_history: hello
                    .capabilities
                    .contains(&(wire::Capability::ActivityHistory as i32)),
                activity_request: None,
                storage_request: None,
                active_prune: None,
                samples: VecDeque::new(),
                inventory: None,
            },
        );
        Ok(())
    }

    pub fn grpc_traffic(&self, id: Uuid) -> Option<GrpcTrafficTotals> {
        let agents = self.agents.lock().expect("agent registry");
        let link = agents.get(&id)?;
        (!*link.cancelled.borrow()).then(|| link.traffic.totals())
    }

    pub fn online_agent_traffic(&self, ids: &[Uuid]) -> (i32, GrpcTrafficTotals) {
        let agents = self.agents.lock().expect("agent registry");
        let mut totals = GrpcTrafficTotals::default();
        let mut count = 0;
        for id in ids {
            if let Some(link) = agents.get(id).filter(|link| !*link.cancelled.borrow()) {
                count += 1;
                let traffic = link.traffic.totals();
                totals.received_bytes =
                    totals.received_bytes.saturating_add(traffic.received_bytes);
                totals.sent_bytes = totals.sent_bytes.saturating_add(traffic.sent_bytes);
            }
        }
        (count, totals)
    }

    pub fn uptime_agents(&self) -> Vec<Uuid> {
        self.agents
            .lock()
            .expect("agent registry")
            .iter()
            .filter_map(|(id, link)| (link.uptime && !*link.cancelled.borrow()).then_some(*id))
            .collect()
    }

    pub fn uptime_push_url(&self, id: Uuid) -> Option<String> {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&id)?
            .uptime_push_url
            .clone()
    }

    pub fn inventory(&self, agent: Uuid) -> Option<Arc<LiveInventory>> {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)?
            .inventory()
            .cloned()
    }

    pub fn known_inventory(&self, agent: Uuid) -> Option<Arc<LiveInventory>> {
        let agents = self.agents.lock().expect("agent registry");
        let link = agents.get(&agent)?;
        if *link.cancelled.borrow() {
            return None;
        }
        link.inventory.clone()
    }

    pub fn inventories(&self) -> Vec<(Uuid, Arc<LiveInventory>)> {
        self.agents
            .lock()
            .expect("agent registry")
            .iter()
            .filter_map(|(id, link)| Some((*id, link.inventory()?.clone())))
            .collect()
    }

    pub fn record_inventory(&self, agent: Uuid, snapshot: wire::InventorySnapshot) {
        let data = inventory(snapshot);
        if let Some(link) = self.agents.lock().expect("agent registry").get_mut(&agent) {
            let resource_revision = link
                .inventory
                .as_ref()
                .filter(|last| last.data["resources"] == data["resources"])
                .map_or_else(Uuid::new_v4, |last| last.resource_revision);
            link.inventory = Some(Arc::new(LiveInventory {
                data,
                resource_revision,
            }));
        }
    }

    pub fn samples(&self, agent: Uuid) -> Vec<Arc<Value>> {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .map(|link| link.samples.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn latest_with_inventory(
        &self,
        agent: Uuid,
    ) -> Option<(Arc<Value>, Option<Arc<LiveInventory>>)> {
        let agents = self.agents.lock().expect("agent registry");
        let link = agents.get(&agent)?;
        Some((link.samples.back()?.clone(), link.inventory().cloned()))
    }

    pub fn latest(&self, agent: Uuid) -> Option<Arc<Value>> {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)?
            .samples
            .back()
            .cloned()
    }

    pub fn hosts(&self, selection: Option<&[Uuid]>) -> HashMap<Uuid, Option<Arc<Value>>> {
        let agents = self.agents.lock().expect("agent registry");
        let sample = |link: &Link| link.samples.back().cloned();
        if let Some(ids) = selection {
            ids.iter()
                .filter_map(|id| Some((*id, sample(agents.get(id)?))))
                .collect()
        } else {
            agents
                .iter()
                .map(|(id, link)| (*id, sample(link)))
                .collect()
        }
    }

    pub fn hosts_matching(&self, search: &str) -> Vec<Uuid> {
        self.agents
            .lock()
            .expect("agent registry")
            .iter()
            .filter_map(|(id, link)| {
                let address_matches = link.samples.back().is_some_and(|sample| {
                    sample["host"]["addresses"][0]["address"]
                        .as_str()
                        .is_some_and(|address| address.contains(search))
                });
                let name_matches = link.inventory().is_some_and(|inventory| {
                    inventory.data["docker_host"]["name"]
                        .as_str()
                        .is_some_and(|name| name.to_lowercase().contains(search))
                });
                (address_matches || name_matches).then_some(*id)
            })
            .collect()
    }

    pub fn record(&self, agent: Uuid, sample: Value) {
        if let Some(link) = self.agents.lock().expect("agent registry").get_mut(&agent) {
            let capacity = if self.latest_only { 1 } else { 60 };
            if link.samples.len() == capacity {
                link.samples.pop_front();
            }
            link.samples.push_back(Arc::new(sample));
        }
    }

    pub fn online(&self) -> HashSet<Uuid> {
        self.agents
            .lock()
            .expect("agent registry")
            .keys()
            .copied()
            .collect()
    }

    pub fn controls(&self, id: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&id)
            .is_some_and(|link| link.controls)
    }

    pub fn recreate(&self, id: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&id)
            .is_some_and(|link| link.recreate && link.controls)
    }

    pub fn recreate_local(&self, id: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&id)
            .is_some_and(|link| link.recreate && link.controls && link.recreate_local)
    }

    pub fn remove_containers(&self, id: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&id)
            .is_some_and(|link| link.remove_containers && link.controls)
    }

    pub fn can_check_images(&self, id: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&id)
            .is_some_and(|link| link.image_checks && link.docker_available())
    }

    pub async fn check_image(
        &self,
        agent: Uuid,
        docker_id: &str,
        registry_credential: Option<wire::RegistryCredential>,
    ) -> Option<wire::ImageCheckResult> {
        if !self.can_check_images(agent) {
            return None;
        }
        let id = Uuid::new_v4();
        let (sender, receiver) = oneshot::channel();
        self.image_checks
            .lock()
            .expect("pending image checks")
            .insert((agent, id), sender);
        let request = ServerPayload::CheckImage(wire::CheckImageUpdate {
            request_id: id.to_string(),
            expected_docker_id: docker_id.to_owned(),
            registry_credential,
            deadline: Some(Timestamp::from(
                std::time::SystemTime::now() + Duration::from_secs(15),
            )),
        });
        let result = if self.send(agent, request).is_ok() {
            tokio::time::timeout(Duration::from_secs(17), receiver)
                .await
                .ok()
                .and_then(Result::ok)
        } else {
            None
        };
        self.image_checks
            .lock()
            .expect("pending image checks")
            .remove(&(agent, id));
        result.filter(|result| result.docker_id == docker_id && result.error.is_none())
    }

    pub fn finish_image_check(&self, agent: Uuid, result: wire::ImageCheckResult) {
        if let Ok(id) = Uuid::parse_str(&result.request_id)
            && let Some(sender) = self
                .image_checks
                .lock()
                .expect("pending image checks")
                .remove(&(agent, id))
        {
            let _ = sender.send(result);
        }
    }

    pub fn can_prune(&self, agent: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .is_some_and(|link| link.prune)
    }

    pub fn reports_agent_data(&self, agent: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .is_some_and(|link| {
                link.agent_data && link.agent_data_snapshot && !*link.cancelled.borrow()
            })
    }

    pub fn prune_in_progress(&self, agent: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .and_then(|link| link.active_prune.as_ref())
            .is_some_and(|(_, sender)| !sender.is_closed())
    }

    pub fn start_prune(
        &self,
        agent: Uuid,
        id: Uuid,
        options: wire::DockerPrune,
    ) -> Result<oneshot::Receiver<wire::DockerPruneResult>, Problem> {
        self.require_live_owner()?;
        let (sender, receiver) = oneshot::channel();
        {
            let mut agents = self.agents.lock().expect("agent registry");
            let link = agents.get_mut(&agent).ok_or(Problem::OFFLINE)?;
            let history = options.history_keep_days.is_some() || options.clear_agent_data;
            if history {
                if !link.agent_data || (options.clear_agent_data && !link.agent_data_snapshot) {
                    return Err(AGENT_DATA_UPGRADE);
                }
            } else if !link.prune {
                return Err(Problem(
                    StatusCode::CONFLICT,
                    "agent_upgrade_required",
                    "Update the agent to prune Docker.",
                ));
            }
            if link
                .active_prune
                .as_ref()
                .is_some_and(|(_, sender)| !sender.is_closed())
            {
                return Err(IN_PROGRESS);
            }
            if !history && !link.docker_available() {
                return Err(Problem(
                    StatusCode::CONFLICT,
                    "docker_unavailable",
                    "Docker inventory is unavailable on this server.",
                ));
            }
            link.commands
                .try_send(Ok(ServerFrame {
                    payload: Some(ServerPayload::PruneDocker(options)),
                }))
                .map_err(|_| Problem::OFFLINE)?;
            link.active_prune = Some((id, sender));
        }
        log::info!("Dispatched prune {id} to agent {agent}");
        Ok(receiver)
    }

    pub async fn wait_for_prune(
        &self,
        agent: Uuid,
        id: Uuid,
        receiver: oneshot::Receiver<wire::DockerPruneResult>,
    ) -> Result<wire::DockerPruneResult, Problem> {
        if let Ok(Ok(result)) = tokio::time::timeout(Duration::from_secs(95), receiver).await {
            if result.history_rows_removed.is_some() {
                return Ok(result);
            }
            let completed = result.steps.iter().filter(|step| step.completed).count();
            if result.rejection.is_empty() && completed == result.steps.len() && completed > 0 {
                log::info!("Docker prune {id} on agent {agent} completed ({completed} steps)");
            } else {
                log::warn!(
                    "Docker prune {id} on agent {agent} reported {completed} completed steps"
                );
            }
            return Ok(result);
        }
        let mut agents = self.agents.lock().expect("agent registry");
        if let Some(link) = agents.get_mut(&agent)
            && link
                .active_prune
                .as_ref()
                .is_some_and(|pending| pending.0 == id)
        {
            link.active_prune = None;
        }
        drop(agents);
        log::warn!("Prune {id} on agent {agent} did not report a result");
        Err(OUTCOME_UNKNOWN)
    }

    pub fn finish_prune(&self, agent: Uuid, result: wire::DockerPruneResult) {
        let Ok(id) = Uuid::parse_str(&result.request_id) else {
            return;
        };
        let mut agents = self.agents.lock().expect("agent registry");
        if let Some(link) = agents.get_mut(&agent)
            && link
                .active_prune
                .as_ref()
                .is_some_and(|pending| pending.0 == id)
            && let Some((_, sender)) = link.active_prune.take()
        {
            let _ = sender.send(result);
        }
    }

    pub fn chart_statistics(&self, agent: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .is_some_and(|link| {
                link.history
                    && link.history_series
                    && link.chart_statistics
                    && !*link.cancelled.borrow()
            })
    }

    pub fn process_chart_rankings(&self, agent: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .is_some_and(|link| {
                link.history
                    && link.history_series
                    && link.chart_statistics
                    && link.process_chart_rankings
                    && !*link.cancelled.borrow()
            })
    }

    pub fn history_concurrency(&self, agent: Uuid, fields: Fields) -> usize {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .map_or(1, |link| link.history_concurrency(fields))
    }

    pub async fn history(
        &self,
        agent: Uuid,
        window: &crate::charts::Window,
        logical_cpus: Option<u32>,
        fields: crate::charts::Fields,
        progress: Option<crate::charts::HistoryProgress>,
        chart: Option<crate::charts::Selection>,
    ) -> Result<Vec<Value>, Problem> {
        use crate::charts::{Window, frame};

        let Window { start, end, step } = *window;
        let statistics = chart.as_ref().is_some_and(|chart| chart.statistics);
        let process_series = chart
            .as_ref()
            .filter(|chart| chart.process_rankings)
            .map(|chart| chart.series);
        let id = Uuid::new_v4();
        let (sender, mut receiver) = mpsc::channel(8);
        {
            let mut agents = self.agents.lock().expect("agent registry");
            let link = agents
                .get_mut(&agent)
                .filter(|link| !*link.cancelled.borrow())
                .ok_or(Problem::OFFLINE)?;
            if !link.history {
                return Err(Problem(
                    StatusCode::CONFLICT,
                    "agent_upgrade_required",
                    "Update the agent to load its stored metrics.",
                ));
            }
            if chart.is_some() && !link.history_series {
                return Err(Problem(
                    StatusCode::CONFLICT,
                    "history_series_unavailable",
                    "Update the agent to load charts individually.",
                ));
            }
            if statistics && !link.chart_statistics {
                return Err(Problem(
                    StatusCode::CONFLICT,
                    "statistics_unavailable",
                    "Chart statistics are unavailable.",
                ));
            }
            if process_series.is_some() && !link.process_chart_rankings {
                return Err(Problem(
                    StatusCode::CONFLICT,
                    "process_rankings_unavailable",
                    "Preloaded process rankings are unavailable.",
                ));
            }
            let limit = if chart.is_some() {
                link.history_concurrency(fields)
            } else {
                1
            };
            let parallel = limit > 1;
            if !link.history_requests.is_empty()
                && (link.history_requests.len() >= limit
                    || link
                        .history_requests
                        .values()
                        .any(|request| !request.parallel))
            {
                return Err(Problem(
                    StatusCode::TOO_MANY_REQUESTS,
                    "history_busy",
                    "This agent is already loading history. Try again shortly.",
                ));
            }
            link.commands
                .try_send(Ok(ServerFrame {
                    payload: Some(ServerPayload::ReadMetricHistory(wire::ReadMetricHistory {
                        request_id: id.to_string(),
                        start_millis: start,
                        end_millis: end,
                        step_seconds: step,
                        fields: match fields {
                            Fields::Full => wire::MetricHistoryFields::Full,
                            Fields::Host => wire::MetricHistoryFields::Host,
                            Fields::Docker | Fields::MobileDocker => {
                                wire::MetricHistoryFields::Docker
                            }
                        }
                        .into(),
                        series: chart.as_ref().map_or(0, |chart| chart.series.into()),
                        gpu_id: chart.as_ref().and_then(|chart| chart.gpu_id.clone()),
                        statistics,
                        process_rankings: process_series.is_some(),
                        limit_chart_rows: fields == Fields::MobileDocker,
                    })),
                }))
                .map_err(|_| Problem::OFFLINE)?;
            link.history_requests.insert(
                id,
                PendingHistory {
                    sender,
                    remaining_chunks: MAX_HISTORY_SAMPLES + 1,
                    parallel,
                },
            );
        }
        let _read = HistoryRead {
            gateway: self,
            agent,
            id,
        };
        let response = tokio::time::timeout(HISTORY_RESPONSE_TIMEOUT, async {
            let mut frames = Vec::new();
            let mut received = 0;
            let mut flush = tokio::time::interval(HISTORY_PROGRESS_INTERVAL);
            flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                let chunk = tokio::select! {
                    chunk = receiver.recv() => chunk?,
                    _ = flush.tick(), if progress.is_some() && !frames.is_empty() => {
                        progress.as_ref()?.send(window, std::mem::take(&mut frames)).await?;
                        continue;
                    }
                };
                if chunk.failed {
                    break;
                }
                if chunk.done {
                    return Some(frames);
                }
                if statistics {
                    if received >= MAX_HISTORY_SAMPLES {
                        return None;
                    }
                    frames.push(crate::charts::statistics_frame(
                        chunk.bucket?,
                        window,
                        process_series,
                        fields == Fields::MobileDocker,
                    )?);
                    received += 1;
                    if let Some(progress) = &progress {
                        progress.send(window, std::mem::take(&mut frames)).await?;
                        flush.reset();
                    }
                    continue;
                }
                let mut sample = chunk.sample?;
                let observed = when(sample.observed_at)?;
                if received >= MAX_HISTORY_SAMPLES
                    || !(start..end).contains(&observed.timestamp_millis())
                {
                    return None;
                }
                match fields {
                    Fields::Host => sample.containers.clear(),
                    Fields::Docker | Fields::MobileDocker => sample.host = None,
                    Fields::Full => {}
                }
                let value = if let Some(chart) = &chart {
                    chart.series.retain(&mut sample, chart.gpu_id.as_deref());
                    chart
                        .series
                        .frame(&metric_data(sample, observed), logical_cpus, fields)
                } else {
                    frame(&metric_data(sample, observed), logical_cpus, fields)
                };
                frames.push(value);
                received += 1;
                if let Some(progress) = &progress
                    && (received == 1 || frames.len() == HISTORY_PROGRESS_BATCH)
                {
                    progress.send(window, std::mem::take(&mut frames)).await?;
                    flush.reset();
                }
            }
            None
        })
        .await;
        if response.is_err() {
            log::warn!("Agent {agent} metric history request {id} timed out for step {step}s");
        }
        response.ok().flatten().ok_or(Problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "history_unavailable",
            "The agent could not load its stored metrics. Try again shortly.",
        ))
    }

    pub fn finish_history(&self, agent: Uuid, id: Uuid) {
        let mut agents = self.agents.lock().expect("agent registry");
        if let Some(link) = agents.get_mut(&agent) {
            link.history_requests.remove(&id);
        }
    }

    pub fn history_sender(
        &self,
        agent: Uuid,
        chunk: &wire::MetricHistoryChunk,
    ) -> Option<(Uuid, mpsc::Sender<wire::MetricHistoryChunk>)> {
        let id = Uuid::parse_str(&chunk.request_id).ok()?;
        let mut agents = self.agents.lock().expect("agent registry");
        let pending = agents.get_mut(&agent)?.history_requests.get_mut(&id)?;
        if pending.remaining_chunks == 0 || pending.sender.is_closed() {
            return None;
        }
        pending.remaining_chunks = if chunk.done || chunk.failed {
            0
        } else {
            pending.remaining_chunks - 1
        };
        Some((id, pending.sender.clone()))
    }

    pub fn disconnect(&self, id: Uuid) {
        if let Some(link) = self.agents.lock().expect("agent registry").get(&id) {
            link.cancelled.send_replace(true);
        }
    }

    pub fn send(&self, id: Uuid, payload: ServerPayload) -> Result<(), Problem> {
        self.require_live_owner()?;
        let agents = self.agents.lock().expect("agent registry");
        let link = agents
            .get(&id)
            .filter(|link| !self.latest_only || !*link.cancelled.borrow())
            .ok_or(Problem::OFFLINE)?;
        let uses_registry_credential = match &payload {
            ServerPayload::Execute(command) => command.registry_credential.is_some(),
            ServerPayload::CheckImage(command) => command.registry_credential.is_some(),
            _ => false,
        };
        if uses_registry_credential && !link.registry_credentials {
            return Err(Problem(
                StatusCode::CONFLICT,
                "registry_credentials_unavailable",
                "Update the agent and connect it using HTTPS to use saved Docker credentials.",
            ));
        }
        if matches!(&payload, ServerPayload::Execute(command) if command.action() == wire::ContainerAction::RecreateLocal)
            && !(link.controls && link.recreate && link.recreate_local)
        {
            return Err(Problem(
                StatusCode::CONFLICT,
                "agent_upgrade_required",
                "Update the agent to recreate a container without pulling its image.",
            ));
        }
        if matches!(&payload, ServerPayload::ScanVulnerabilities(command) if !command.container_id.is_empty())
            && !(link.vulnerability_scan && link.targeted_vulnerability_scan)
        {
            return Err(Problem(
                StatusCode::CONFLICT,
                "agent_upgrade_required",
                "Update the agent to scan an individual Docker image.",
            ));
        }
        link.commands
            .try_send(Ok(ServerFrame {
                payload: Some(payload),
            }))
            .map_err(|_| Problem::OFFLINE)
    }

    pub fn open_logs(
        &self,
        agent: Uuid,
        stream: Uuid,
        docker_id: String,
        events: mpsc::Sender<Value>,
    ) -> Result<(), Problem> {
        self.logs
            .lock()
            .expect("log registry")
            .insert((agent, stream), events);
        if let Err(error) = self.send(
            agent,
            ServerPayload::OpenLogs(wire::OpenContainerLogs {
                stream_id: stream.to_string(),
                expected_docker_id: docker_id,
                tail_lines: 100,
                follow: true,
                resume_after: None,
            }),
        ) {
            self.logs
                .lock()
                .expect("log registry")
                .remove(&(agent, stream));
            return Err(error);
        }
        Ok(())
    }

    pub fn watch_operation(&self, id: Uuid, socket: Uuid, sender: mpsc::Sender<Value>) -> bool {
        self.operation_streams.watch(id, socket, sender)
    }

    pub fn close_operation(&self, id: Uuid, socket: Uuid) {
        self.operation_streams.close(id, socket);
    }

    pub fn record_operation(&self, id: Uuid, sequence: u64, event: operation_stream::Event) {
        self.operation_streams.publish(id, sequence, event);
    }

    pub fn close_logs(&self, agent: Uuid, stream: Uuid) {
        self.logs
            .lock()
            .expect("log registry")
            .remove(&(agent, stream));
        let _ = self.send(
            agent,
            ServerPayload::CloseLogs(wire::CloseContainerLogs {
                stream_id: stream.to_string(),
            }),
        );
    }

    pub fn accept_log(&self, agent: Uuid, value: wire::ContainerLogEvent) {
        if let (Ok(id), Some(event)) = (Uuid::parse_str(&value.stream_id), value.event) {
            match event {
                        wire::container_log_event::Event::Chunk(chunk) => {
                            if let Some(output) = chunk.output {
                                let bytes = &output.data[..output.data.len().min(8192)];
                                self.log(agent, id, json!({
                                    "type":"log.chunk","stream":id,"time":when(chunk.observed_at),
                                    "channel":output.channel,"text":String::from_utf8_lossy(bytes)
                                }), false);
                            }
                        }
                        wire::container_log_event::Event::End(end) => self.log(agent, id,
                            json!({"type":"log.end","stream":id,"error":end.error.map(|error|error.message)}), true),
                    }
        }
    }

    fn log(&self, agent: Uuid, stream: Uuid, event: Value, ended: bool) {
        let mut logs = self.logs.lock().expect("log registry");
        let queued = logs
            .get(&(agent, stream))
            .map(|sender| sender.try_send(event));
        if ended || queued.as_ref().is_some_and(Result::is_err) {
            if queued.is_some() && !ended {
                // End a lagging stream and keep log pressure away from telemetry and control.
                if let Some(sender) = logs.remove(&(agent, stream)) {
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(5), sender.send(json!({
                            "type":"log.end","stream":stream,"error":"Log consumer fell behind. Reopen logs to continue."
                        }))).await;
                    });
                }
                drop(logs);
                self.close_logs(agent, stream);
            } else {
                logs.remove(&(agent, stream));
            }
        }
    }

    pub fn remove(&self, agent: Uuid) {
        let mut agents = self.agents.lock().expect("agent registry");
        let mut logs = self.logs.lock().expect("log registry");
        logs.retain(|(id, stream), sender| {
            if *id != agent {
                return true;
            }
            let _ = sender
                .try_send(json!({"type":"log.end","stream":stream,"error":"Agent disconnected."}));
            false
        });
        agents.remove(&agent);
    }
}

use crate::docker::ProcessSort as Sort;

const PROCESS_SAMPLE_FAILED: Problem = Problem(
    StatusCode::SERVICE_UNAVAILABLE,
    "process_sample_failed",
    "The agent could not read the process list.",
);

impl Gateway {
    pub async fn read_host_processes(
        &self,
        agent: Uuid,
        sort: Sort,
        page: u32,
        refresh: bool,
        search: Option<String>,
    ) -> Result<(wire::HostProcessPage, bool), Problem> {
        let search = search.unwrap_or_default();
        let search = search.trim();
        let (reads, name_sort_available) = {
            let agents = self.agents.lock().expect("agent registry");
            let link = agents
                .get(&agent)
                .filter(|link| !*link.cancelled.borrow())
                .ok_or(Problem::OFFLINE)?;
            if !link.host_processes {
                return Err(Problem(
                    StatusCode::CONFLICT,
                    "agent_upgrade_required",
                    "Update the agent to view host processes.",
                ));
            }
            (Arc::clone(&link.process_reads), link.process_name_sort)
        };
        // Multiple consoles can read pages from the same agent snapshot in order.
        let _read = tokio::time::timeout(Duration::from_secs(2), reads.lock())
            .await
            .map_err(|_| Problem::LIMITED)?;

        let id = Uuid::new_v4();
        let (sender, receiver) = oneshot::channel();
        {
            let mut agents = self.agents.lock().expect("agent registry");
            let link = agents
                .get_mut(&agent)
                .filter(|link| {
                    !*link.cancelled.borrow() && Arc::ptr_eq(&link.process_reads, &reads)
                })
                .ok_or(Problem::OFFLINE)?;
            if link
                .process_request
                .as_ref()
                .is_some_and(|(_, sender)| !sender.is_closed())
            {
                return Err(Problem::OFFLINE);
            }
            let sort = match sort {
                Sort::Name if name_sort_available => wire::ProcessSort::Name,
                Sort::Name | Sort::Cpu => wire::ProcessSort::Cpu,
                Sort::Memory => wire::ProcessSort::Memory,
            };
            link.commands
                .try_send(Ok(ServerFrame {
                    payload: Some(ServerPayload::ReadHostProcesses(wire::ReadHostProcesses {
                        request_id: id.to_string(),
                        sort: sort.into(),
                        page,
                        refresh,
                        search: search.to_owned(),
                    })),
                }))
                .map_err(|_| Problem::OFFLINE)?;
            link.process_request = Some((id, sender));
        }
        let response = tokio::time::timeout(Duration::from_secs(7), receiver)
            .await
            .map_err(|_| PROCESS_SAMPLE_FAILED)?
            .map_err(|_| Problem::OFFLINE)?;
        if response.failed {
            return Err(PROCESS_SAMPLE_FAILED);
        }
        Ok((response, name_sort_available))
    }

    pub fn finish_host_processes(&self, agent: Uuid, page: wire::HostProcessPage) {
        let Ok(id) = Uuid::parse_str(&page.request_id) else {
            return;
        };
        let mut agents = self.agents.lock().expect("agent registry");
        if let Some(link) = agents.get_mut(&agent)
            && link
                .process_request
                .as_ref()
                .is_some_and(|pending| pending.0 == id)
            && let Some((_, sender)) = link.process_request.take()
        {
            let _ = sender.send(page);
        }
    }
}

#[cfg(test)]
mod compatibility_tests {
    use super::*;

    #[test]
    fn registry_credentials_are_sent_only_to_supported_agents() {
        let gateway = Gateway::default();
        for supported in [false, true] {
            let agent = Uuid::new_v4();
            let (commands, mut requests) = mpsc::channel(2);
            let (cancelled, _receiver) = watch::channel(false);
            let capabilities = if supported {
                vec![wire::Capability::RegistryCredentials.into()]
            } else {
                vec![]
            };
            gateway
                .register(
                    agent,
                    &wire::AgentHello {
                        capabilities,
                        ..Default::default()
                    },
                    commands,
                    cancelled,
                    Arc::default(),
                )
                .unwrap();
            let command = ServerPayload::Execute(wire::ExecuteContainerOperation {
                registry_credential: Some(wire::RegistryCredential {
                    registry: "registry.example".into(),
                    username: "user".into(),
                    password: "private-token".into(),
                }),
                ..Default::default()
            });
            assert!(!format!("{command:?}").contains("private-token"));
            assert_eq!(gateway.send(agent, command).is_ok(), supported);
            assert_eq!(requests.try_recv().is_ok(), supported);
        }
    }

    #[test]
    fn targeted_vulnerability_scans_require_the_new_agent_capability() {
        let gateway = Gateway::default();
        for supported in [false, true] {
            let agent = Uuid::new_v4();
            let (commands, mut requests) = mpsc::channel(2);
            let (cancelled, _receiver) = watch::channel(false);
            let mut capabilities = vec![wire::Capability::VulnerabilityScan.into()];
            if supported {
                capabilities.push(wire::Capability::TargetedVulnerabilityScan.into());
            }
            gateway
                .register(
                    agent,
                    &wire::AgentHello {
                        capabilities,
                        ..Default::default()
                    },
                    commands,
                    cancelled,
                    Arc::default(),
                )
                .unwrap();
            assert!(gateway.can_scan_vulnerabilities(agent));
            assert_eq!(gateway.can_scan_container_vulnerabilities(agent), supported);
            assert!(
                gateway
                    .send(
                        agent,
                        ServerPayload::ScanVulnerabilities(wire::ScanVulnerabilities {
                            batched_report: true,
                            ..Default::default()
                        },)
                    )
                    .is_ok()
            );
            assert!(requests.try_recv().is_ok());
            let targeted = ServerPayload::ScanVulnerabilities(wire::ScanVulnerabilities {
                batched_report: true,
                container_id: "a".repeat(64),
                ..Default::default()
            });
            assert_eq!(gateway.send(agent, targeted).is_ok(), supported);
            assert_eq!(requests.try_recv().is_ok(), supported);
        }
    }

    #[test]
    fn cached_recreation_requires_the_new_agent_capability() {
        let gateway = Gateway::default();
        for supported in [false, true] {
            let agent = Uuid::new_v4();
            let (commands, mut requests) = mpsc::channel(2);
            let (cancelled, _receiver) = watch::channel(false);
            let mut capabilities = vec![
                wire::Capability::ContainerLifecycle.into(),
                wire::Capability::ContainerRecreate.into(),
            ];
            if supported {
                capabilities.push(wire::Capability::ContainerRecreateLocal.into());
            }
            gateway
                .register(
                    agent,
                    &wire::AgentHello {
                        capabilities,
                        ..Default::default()
                    },
                    commands,
                    cancelled,
                    Arc::default(),
                )
                .unwrap();
            let command = |action: wire::ContainerAction| {
                ServerPayload::Execute(wire::ExecuteContainerOperation {
                    action: action.into(),
                    ..Default::default()
                })
            };
            assert!(gateway.recreate(agent));
            assert_eq!(gateway.recreate_local(agent), supported);
            assert!(
                gateway
                    .send(
                        agent,
                        command(wire::ContainerAction::PullAndRecreateRunning)
                    )
                    .is_ok()
            );
            assert!(requests.try_recv().is_ok());
            assert_eq!(
                gateway
                    .send(agent, command(wire::ContainerAction::RecreateLocal))
                    .is_ok(),
                supported
            );
            assert_eq!(requests.try_recv().is_ok(), supported);
        }
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;
    use crate::charts::{Fields, HistoryProgress, Selection, Series, Window};

    #[tokio::test]
    async fn parallel_history_replies_can_finish_out_of_order() {
        let gateway = Gateway::default();
        let agent = Uuid::new_v4();
        let (commands, mut requests) = mpsc::channel(2);
        let (cancel, _cancelled) = watch::channel(false);
        gateway
            .register(
                agent,
                &wire::AgentHello {
                    capabilities: vec![
                        wire::Capability::MetricHistory.into(),
                        wire::Capability::MetricHistorySeries.into(),
                        wire::Capability::ParallelMetricHistory.into(),
                    ],
                    ..Default::default()
                },
                commands,
                cancel,
                Arc::default(),
            )
            .unwrap();
        assert!(gateway.history_concurrency(agent, Fields::Host) > 1);
        assert_eq!(gateway.history_concurrency(agent, Fields::Docker), 1);

        let window = Window {
            start: 30_000,
            end: 3_630_000,
            step: 30,
        };
        let read = |series| {
            gateway.history(
                agent,
                &window,
                None,
                Fields::Host,
                None,
                Some(Selection {
                    statistics: false,
                    process_rankings: false,
                    series,
                    gpu_id: None,
                }),
            )
        };
        let (memory_finished, wait_for_memory) = oneshot::channel();
        let memory = async {
            let frames = read(Series::Memory).await.unwrap();
            assert_eq!(frames[0]["memory"]["used"], 64);
            assert!(frames[0].get("cpu").is_none());
            memory_finished.send(()).unwrap();
        };
        let peer = async {
            let mut pending = HashMap::new();
            for _ in 0..2 {
                let Some(ServerPayload::ReadMetricHistory(query)) =
                    requests.recv().await.unwrap().unwrap().payload
                else {
                    panic!("expected a metric history request");
                };
                pending.insert(query.series(), query.request_id);
            }
            let memory_id = pending.remove(&Series::Memory).unwrap();
            let sample = wire::MetricHistoryChunk {
                request_id: memory_id.clone(),
                sample: Some(wire::MetricBatch {
                    observed_at: Some((std::time::UNIX_EPOCH + Duration::from_secs(30)).into()),
                    host: Some(wire::HostMetrics {
                        cpu_percent: Some(25.0),
                        memory: Some(wire::MemoryMetrics {
                            used_bytes: 64,
                            capacity_bytes: 128,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let (_, reply) = gateway.history_sender(agent, &sample).unwrap();
            reply.send(sample).await.unwrap();
            let done = wire::MetricHistoryChunk {
                request_id: memory_id,
                done: true,
                ..Default::default()
            };
            let (_, reply) = gateway.history_sender(agent, &done).unwrap();
            reply.send(done).await.unwrap();

            wait_for_memory.await.unwrap();
            let failed = wire::MetricHistoryChunk {
                request_id: pending.remove(&Series::Cpu).unwrap(),
                done: true,
                failed: true,
                ..Default::default()
            };
            let (_, reply) = gateway.history_sender(agent, &failed).unwrap();
            reply.send(failed).await.unwrap();
        };
        let (cpu, (), ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(read(Series::Cpu), memory, peer)
        })
        .await
        .unwrap();
        assert_eq!(cpu.unwrap_err().1, "history_unavailable");
    }

    #[tokio::test]
    async fn docker_history_runs_four_series_at_once_with_capable_agents() {
        let gateway = Gateway::default();
        let agent = Uuid::new_v4();
        let (commands, mut requests) = mpsc::channel(5);
        let (cancel, _cancelled) = watch::channel(false);
        gateway
            .register(
                agent,
                &wire::AgentHello {
                    capabilities: vec![
                        wire::Capability::MetricHistory.into(),
                        wire::Capability::MetricHistorySeries.into(),
                        wire::Capability::ParallelDockerMetricHistory.into(),
                    ],
                    ..Default::default()
                },
                commands,
                cancel,
                Arc::default(),
            )
            .unwrap();
        assert_eq!(gateway.history_concurrency(agent, Fields::Docker), 4);

        let window = Window {
            start: 30_000,
            end: 3_630_000,
            step: 30,
        };
        let read = |series| {
            gateway.history(
                agent,
                &window,
                None,
                Fields::Docker,
                None,
                Some(Selection {
                    statistics: false,
                    process_rankings: false,
                    series,
                    gpu_id: None,
                }),
            )
        };
        let peer = async {
            let mut pending = Vec::new();
            for _ in 0..4 {
                let Some(ServerPayload::ReadMetricHistory(query)) =
                    requests.recv().await.unwrap().unwrap().payload
                else {
                    panic!("expected a metric history request");
                };
                assert_eq!(query.fields(), wire::MetricHistoryFields::Docker);
                pending.push(query.request_id);
            }
            assert_eq!(read(Series::DockerCpu).await.unwrap_err().1, "history_busy");
            for request_id in pending.into_iter().rev() {
                let done = wire::MetricHistoryChunk {
                    request_id,
                    done: true,
                    ..Default::default()
                };
                let (_, reply) = gateway.history_sender(agent, &done).unwrap();
                reply.send(done).await.unwrap();
            }
        };
        let (cpu, memory, network, disk, ()) =
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(
                    read(Series::DockerCpu),
                    read(Series::DockerMemory),
                    read(Series::DockerNetwork),
                    read(Series::DockerDiskIo),
                    peer,
                )
            })
            .await
            .unwrap();
        for result in [cpu, memory, network, disk] {
            assert!(result.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn delivers_host_and_docker_history_before_the_agent_finishes() {
        let gateway = Gateway::default();
        let agent = Uuid::new_v4();
        let (commands, mut received) = mpsc::channel(1);
        let (cancel, _cancelled) = watch::channel(false);
        gateway
            .register(
                agent,
                &wire::AgentHello {
                    capabilities: vec![wire::Capability::MetricHistory as i32],
                    ..Default::default()
                },
                commands,
                cancel,
                Arc::default(),
            )
            .unwrap();
        let window = Window {
            start: 30_000,
            end: 3_630_000,
            step: 30,
        };
        for fields in [Fields::Host, Fields::Docker, Fields::MobileDocker] {
            let request = Uuid::new_v4();
            let (sender, mut chunks) = mpsc::channel(4);
            let read = gateway.history(
                agent,
                &window,
                None,
                fields,
                Some(HistoryProgress::new(request, sender)),
                None,
            );
            let peer = async {
                let Some(ServerPayload::ReadMetricHistory(query)) =
                    received.recv().await.unwrap().unwrap().payload
                else {
                    panic!("expected a metric history request");
                };
                assert_eq!(query.limit_chart_rows, fields == Fields::MobileDocker);
                let start = std::time::UNIX_EPOCH + Duration::from_millis(30_000);
                let sample = wire::MetricHistoryChunk {
                    request_id: query.request_id.clone(),
                    sample: Some(wire::MetricBatch {
                        observed_at: Some(start.into()),
                        host: Some(wire::HostMetrics {
                            cpu_percent: Some(25.0),
                            ..Default::default()
                        }),
                        containers: (1..=40)
                            .map(|i| wire::ContainerMetrics {
                                docker_id: format!("container-{i:02}"),
                                host_cpu_percent: Some(f64::from(i)),
                                ..Default::default()
                            })
                            .collect(),
                        ..Default::default()
                    }),
                    ..Default::default()
                };
                let (_, reply) = gateway.history_sender(agent, &sample).unwrap();
                reply.send(sample).await.unwrap();

                // Leave the simulated agent request open until the first update arrives.
                let first = tokio::time::timeout(Duration::from_secs(1), chunks.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(first["id"], json!(request));
                assert_eq!(first["data"]["start"], window.start);
                let frame = &first["data"]["frames"][0];
                if fields == Fields::Host {
                    assert_eq!(frame["cpu"], 25.0);
                } else if fields == Fields::MobileDocker {
                    assert_eq!(
                        frame["containers"].as_array().unwrap().len(),
                        crate::charts::DOCKER_CHART_LIMIT
                    );
                    assert_eq!(frame["containers"][0][2], 21.0);
                } else {
                    assert_eq!(frame["containers"].as_array().unwrap().len(), 40);
                    assert_eq!(frame["containers"][0][2], 1.0);
                }

                let finished = wire::MetricHistoryChunk {
                    request_id: query.request_id,
                    done: true,
                    ..Default::default()
                };
                let (_, reply) = gateway.history_sender(agent, &finished).unwrap();
                reply.send(finished).await.unwrap();
            };
            let (final_frames, ()) = tokio::join!(read, peer);
            assert!(final_frames.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn streams_rankings_with_each_statistics_frame() {
        let gateway = Gateway::default();
        let agent = Uuid::new_v4();
        let (commands, mut received) = mpsc::channel(1);
        let (cancel, _cancelled) = watch::channel(false);
        gateway
            .register(
                agent,
                &wire::AgentHello {
                    capabilities: vec![
                        wire::Capability::MetricHistory.into(),
                        wire::Capability::MetricHistorySeries.into(),
                        wire::Capability::ChartStatistics.into(),
                        wire::Capability::ProcessChartRankings.into(),
                    ],
                    ..Default::default()
                },
                commands,
                cancel,
                Arc::default(),
            )
            .unwrap();
        let window = Window {
            start: 30_000,
            end: 90_000,
            step: 30,
        };
        for (progressive, abandoned) in [(false, false), (true, false), (true, true)] {
            let request = Uuid::new_v4();
            let (sender, mut chunks) = mpsc::channel(4);
            let (view, _) = watch::channel(());
            let read = gateway.history(
                agent,
                &window,
                None,
                Fields::Host,
                progressive
                    .then(|| HistoryProgress::new(request, sender).for_view(view.subscribe())),
                Some(Selection {
                    series: Series::Cpu,
                    gpu_id: None,
                    statistics: true,
                    process_rankings: true,
                }),
            );
            let peer = async {
                let Some(ServerPayload::ReadMetricHistory(query)) =
                    received.recv().await.unwrap().unwrap().payload
                else {
                    panic!("expected a metric history request");
                };
                for time in [30_000, 60_000] {
                    let chunk = wire::MetricHistoryChunk {
                        request_id: query.request_id.clone(),
                        bucket: Some(wire::MetricBucket {
                            start_millis: time,
                            rows: vec![wire::MetricStatistic {
                                id: "cpu".into(),
                                sum: 60.0,
                                count: 2,
                                peak: 40.0,
                                peak_at_millis: time,
                                ..Default::default()
                            }],
                            process_rankings: Some(wire::ProcessPeaks {
                                rows: vec![wire::ProcessPeak {
                                    pid: 9,
                                    name: "worker".into(),
                                    value: 10.0,
                                    peak: Some(15.0),
                                    peak_at_millis: Some(time),
                                }],
                            }),
                        }),
                        ..Default::default()
                    };
                    let (_, reply) = gateway.history_sender(agent, &chunk).unwrap();
                    reply.send(chunk).await.unwrap();
                    if progressive && (!abandoned || time == 30_000) {
                        let chunk = tokio::time::timeout(Duration::from_secs(1), chunks.recv())
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(chunk["id"], json!(request));
                        assert_eq!(
                            chunk["data"]["frames"][0]["process_rankings"]["cpu"][0]["peak_at"],
                            time
                        );
                        if abandoned {
                            view.send_replace(());
                        }
                    }
                }
                let done = wire::MetricHistoryChunk {
                    request_id: query.request_id,
                    done: true,
                    ..Default::default()
                };
                let (_, reply) = gateway.history_sender(agent, &done).unwrap();
                reply.send(done).await.unwrap();
            };
            let (frames, ()) = tokio::join!(read, peer);
            let frames = frames.unwrap();
            if progressive {
                assert!(frames.is_empty());
                assert!(chunks.try_recv().is_err());
            } else {
                assert_eq!(frames.len(), 2);
                assert_eq!(frames[1]["process_rankings"]["cpu"][0]["peak_at"], 60_000);
            }
        }
    }
}
