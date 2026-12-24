use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::{commands::View, protocol as wire};

pub use wire::MetricHistorySeries as Series;

pub const HISTORY_SERIES_CAPABILITY: &str = "chart_history_series";
pub const STATISTICS_CAPABILITY: &str = "chart_statistics";
pub const PROCESS_RANKINGS_CAPABILITY: &str = "process_chart_rankings";
/// Maximum number of ranked processes per chart measurement.
pub const PROCESS_CHART_LIMIT: usize = crate::activity::PROCESS_LIMIT;
/// Maximum number of ranked containers per chart measurement.
pub const DOCKER_CHART_LIMIT: usize = 20;
pub const HISTORY_CONCURRENCY_FIELD: &str = "chart_history_concurrency";
pub const HISTORY_END_FIELD: &str = "chart_history_end";
pub const MAX_PARALLEL_HISTORY_READS: usize = 10;
pub const MAX_PARALLEL_DOCKER_HISTORY_READS: usize = 4;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub agent: Uuid,
    pub range: Range,
    pub probe: Option<Uuid>,
    #[serde(default)]
    pub progress: bool,
    pub chart: Option<Selection>,
    pub end: Option<i64>,
}

impl Query {
    pub fn view_scoped_progress(&self) -> bool {
        self.progress
            && (matches!(self.range, Range::Live)
                || self
                    .chart
                    .as_ref()
                    .is_some_and(|chart| chart.process_rankings))
    }

    pub fn window(&self, now: DateTime<Utc>, fields: Fields) -> Option<Window> {
        if let Some(chart) = &self.chart {
            if (self.progress && !chart.process_rankings)
                || self.probe.is_some()
                || matches!(self.range, Range::Live)
                || fields.scope() != chart.series.fields()
                || !chart.valid()
            {
                return None;
            }
        } else if self.end.is_some() {
            return None;
        }
        let end = match self.end {
            Some(value) => {
                let end = DateTime::from_timestamp_millis(value)?;
                if end > now || end < now - chrono::TimeDelta::minutes(5) {
                    return None;
                }
                end
            }
            None => now,
        };
        let mut window = self.range.window(end);
        if self.chart.as_ref().is_some_and(|chart| chart.statistics) {
            let offset = window.end.rem_euclid(30_000);
            window.start -= offset;
            window.end -= offset;
        }
        Some(window)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub series: Series,
    pub gpu_id: Option<String>,
    #[serde(default)]
    pub statistics: bool,
    #[serde(default)]
    pub process_rankings: bool,
}

impl Selection {
    fn valid(&self) -> bool {
        if self.statistics && !self.series.supports_statistics() {
            return false;
        }
        if self.process_rankings && (!self.statistics || !self.series.supports_process_rankings()) {
            return false;
        }
        match self.series {
            Series::Unspecified => false,
            Series::GpuUtilization
            | Series::GpuMemory
            | Series::GpuTemperature
            | Series::GpuPower => self
                .gpu_id
                .as_ref()
                .is_some_and(|id| !id.is_empty() && id.len() <= 128),
            _ => self.gpu_id.is_none(),
        }
    }
}

impl Series {
    pub fn supports_process_rankings(self) -> bool {
        matches!(self, Self::Cpu | Self::Memory)
    }

    pub fn supports_statistics(self) -> bool {
        matches!(
            self,
            Self::Cpu
                | Self::Memory
                | Self::Bandwidth
                | Self::DiskIo
                | Self::DockerCpu
                | Self::DockerMemory
                | Self::DockerNetwork
                | Self::DockerDiskIo
        )
    }

    fn fields(self) -> Fields {
        match self {
            Self::DockerCpu | Self::DockerMemory | Self::DockerNetwork | Self::DockerDiskIo => {
                Fields::Docker
            }
            _ => Fields::Host,
        }
    }

    /// Keep only the measurements needed for the requested chart.
    pub fn retain(self, sample: &mut wire::MetricBatch, gpu_id: Option<&str>) {
        use std::mem::take;

        if self == Self::Unspecified {
            return;
        }
        if self.fields() == Fields::Docker {
            sample.host = None;
            for container in &mut sample.containers {
                let original = take(container);
                container.docker_id = original.docker_id;
                container.name = original.name;
                match self {
                    Self::DockerCpu => {
                        container.cpu_percent = original.cpu_percent;
                        container.host_cpu_percent = original.host_cpu_percent;
                    }
                    Self::DockerMemory => container.memory = original.memory,
                    Self::DockerNetwork => container.network = original.network,
                    Self::DockerDiskIo => container.disk_io = original.disk_io,
                    _ => unreachable!("Docker series"),
                }
            }
            return;
        }

        sample.containers.clear();
        if let Some(host) = sample.host.as_mut() {
            let original = take(host);
            match self {
                Self::Cpu => host.cpu_percent = original.cpu_percent,
                Self::Memory => {
                    host.memory = original.memory;
                    host.swap = original.swap;
                }
                Self::Load => host.load = original.load,
                Self::Bandwidth => host.network = original.network,
                Self::DiskIo => host.root_disk = original.root_disk,
                Self::Temperature => host.temperatures = original.temperatures,
                _ => {
                    host.gpus = original
                        .gpus
                        .into_iter()
                        .filter(|gpu| Some(gpu.id.as_str()) == gpu_id)
                        .map(|original| {
                            let mut gpu = wire::GpuMetrics {
                                id: original.id,
                                name: original.name,
                                supported: original.supported,
                                ..Default::default()
                            };
                            match self {
                                Self::GpuUtilization => {
                                    gpu.utilization_percent = original.utilization_percent
                                }
                                Self::GpuMemory => gpu.memory = original.memory,
                                Self::GpuTemperature => {
                                    gpu.temperature_celsius = original.temperature_celsius
                                }
                                Self::GpuPower => gpu.power_watts = original.power_watts,
                                _ => unreachable!("GPU series"),
                            }
                            gpu
                        })
                        .collect();
                }
            }
        }
    }

    pub(crate) fn frame(self, sample: &Value, logical_cpus: Option<u32>, fields: Fields) -> Value {
        let mut value = frame(sample, logical_cpus, fields);
        if fields == Fields::Host {
            let keys: &[&str] = match self {
                Self::Cpu => &["cpu"],
                Self::Memory => &["memory", "swap"],
                Self::Load => &["load"],
                Self::Bandwidth => &["bandwidth"],
                Self::DiskIo => &["disk_io"],
                Self::Temperature => &["temperatures"],
                _ => &["gpus"],
            };
            value
                .as_object_mut()
                .expect("chart frame")
                .retain(|key, _| key == "time" || keys.contains(&key.as_str()));
        }
        value
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fields {
    Full,
    Host,
    Docker,
    MobileDocker,
}

impl Fields {
    fn scope(self) -> Self {
        match self {
            Self::MobileDocker => Self::Docker,
            _ => self,
        }
    }

    pub fn for_mobile_view(view: Option<&View>) -> Self {
        match view {
            Some(View::Servers { agent: Some(_), .. }) => Self::Host,
            Some(View::Docker { .. }) => Self::Docker,
            _ => Self::Full,
        }
    }
}

#[derive(Deserialize)]
pub enum Range {
    #[serde(rename = "live")]
    Live,
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "12h")]
    HalfDay,
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
    #[serde(rename = "30d")]
    Month,
}

impl Range {
    pub fn window(&self, now: DateTime<Utc>) -> Window {
        let (seconds, step) = match self {
            Self::Live => (60, 1),
            Self::Hour => (3_600, 30),
            Self::HalfDay => (43_200, 360),
            Self::Day => (86_400, 720),
            Self::Week => (604_800, 5_040),
            Self::Month => (2_592_000, 21_600),
        };
        let end = now.timestamp_millis();
        Window {
            start: end - seconds * 1_000,
            end,
            step,
        }
    }
}

#[derive(Serialize)]
pub struct Window {
    pub start: i64,
    pub end: i64,
    pub step: u32,
}

impl Window {
    pub fn live_frames(
        &self,
        samples: impl IntoIterator<Item = std::sync::Arc<Value>>,
        logical_cpus: Option<u32>,
        fields: Fields,
    ) -> Vec<Value> {
        samples
            .into_iter()
            .filter(|sample| {
                sample["observed_at"]
                    .as_str()
                    .and_then(|time| DateTime::parse_from_rfc3339(time).ok())
                    .is_some_and(|time| time.timestamp_millis() >= self.start)
            })
            .map(|sample| frame(&sample, logical_cpus, fields))
            .collect()
    }
}

#[derive(Serialize)]
pub struct History {
    #[serde(flatten)]
    pub window: Window,
    pub frames: Vec<Value>,
    pub latency: Vec<Value>,
}

pub const HISTORY_PROGRESS_CAPABILITY: &str = "chart_history_progress";

/// Sends bounded, request-correlated history updates before the ordinary reply.
pub struct HistoryProgress {
    request: Uuid,
    sender: mpsc::Sender<Value>,
    view: Option<watch::Receiver<()>>,
}

impl HistoryProgress {
    pub fn new(request: Uuid, sender: mpsc::Sender<Value>) -> Self {
        Self {
            request,
            sender,
            view: None,
        }
    }

    pub fn for_view(mut self, view: watch::Receiver<()>) -> Self {
        self.view = Some(view);
        self
    }

    fn view_changed(&self) -> bool {
        self.view
            .as_ref()
            .is_some_and(|view| view.has_changed().unwrap_or(true))
    }

    pub(crate) async fn send(&self, window: &Window, frames: Vec<Value>) -> Option<()> {
        if self.view_changed() {
            return Some(());
        }
        let permit = self.sender.reserve().await.ok()?;
        // Keep consuming the agent's correlated replies after navigation, but
        // don't send abandoned chart data through the client's WebSocket.
        if self.view_changed() {
            return Some(());
        }
        permit.send(json!({
                "type": "chart_history.chunk",
                "id": self.request,
                "data": {"start": window.start, "end": window.end, "step": window.step, "frames": frames},
            }));
        Some(())
    }

    pub async fn send_live(&self, window: &Window, frames: Vec<Value>) -> Option<()> {
        for frame in frames {
            self.send(window, vec![frame]).await?;
        }
        Some(())
    }
}

pub fn frame(sample: &Value, logical_cpus: Option<u32>, fields: Fields) -> Value {
    if fields.scope() == Fields::Docker {
        return json!({
            "time": sample["observed_at"],
            "containers": containers(sample, logical_cpus, fields == Fields::MobileDocker),
            "docker_available": sample["docker_available"],
        });
    }
    let host = &sample["host"];
    let links = host["network"].as_array().into_iter().flatten();
    let eligible = links.clone().filter(|link| bandwidth_interface(link));
    let mut result = json!({
        "time": sample["observed_at"],
        "cpu": host["cpu"], "memory": host["memory"], "swap": host["swap"],
        "disk_io": host["root_disk"], "load": host["load"],
        "temperatures": host["temperatures"], "gpus": host["gpus"],
        "bandwidth": {
            "receive_rate": sum_rates(eligible.clone(), "receive_rate"),
            "transmit_rate": sum_rates(eligible, "transmit_rate"),
        },
    });
    if fields == Fields::Host
        && let Some(rankings) = sample.get("process_rankings")
    {
        result["process_rankings"] = rankings.clone();
    }
    if fields == Fields::Full {
        let root = host["filesystems"].as_array().and_then(|disks| {
            disks.iter().find(|disk| disk["path"] == "/").or_else(|| {
                // VM-backed agents can report a shared host filesystem in place of "/".
                (disks.len() == 1).then(|| &disks[0])
            })
        });
        result["disk"] = json!(root);
        result["network"] = Value::Array(
            links
                .take(64)
                .map(|link| json!([link["name"], link["receive_rate"], link["transmit_rate"]]))
                .collect(),
        );
        result["containers"] = Value::Array(containers(sample, logical_cpus, false));
        result["docker_available"] = sample["docker_available"].clone();
    }
    result
}

fn containers(sample: &Value, logical_cpus: Option<u32>, ranked: bool) -> Vec<Value> {
    let mut rows: Vec<_> = sample["containers"]
        .as_array()
        .into_iter()
        .flatten()
        .take(if ranked { usize::MAX } else { 500 })
        .map(|container| {
            let links = container["network"].as_array().into_iter().flatten();
            json!([
                container["id"],
                container["name"],
                container_cpu_percent(container, logical_cpus),
                container["memory"]["used"],
                sum_rates(links.clone(), "receive_rate"),
                sum_rates(links, "transmit_rate"),
                container["disk_io"]["read_rate"],
                container["disk_io"]["write_rate"],
            ])
        })
        .collect();
    if ranked {
        let selected = {
            let metrics = rows
                .iter()
                .map(|row| {
                    (
                        row[0].as_str().unwrap_or_default(),
                        [
                            row[2].as_f64(),
                            row[3].as_f64(),
                            combined_rates(row[4].as_f64(), row[5].as_f64()),
                            combined_rates(row[6].as_f64(), row[7].as_f64()),
                        ],
                    )
                })
                .collect::<Vec<_>>();
            top_docker_metrics(&metrics)
        };
        rows = rows
            .into_iter()
            .zip(selected)
            .filter_map(|(mut row, selected)| {
                if !selected.iter().any(|&keep| keep) {
                    return None;
                }
                // Preserve the positional row contract. A metric outside its own
                // top twenty is absent even when this container ranks in another.
                for (keep, columns) in selected.into_iter().zip([2..3, 3..4, 4..6, 6..8]) {
                    if !keep {
                        for column in columns {
                            row[column] = Value::Null;
                        }
                    }
                }
                Some(row)
            })
            .collect();
    }
    rows
}

pub(crate) fn container_cpu_percent(container: &Value, logical_cpus: Option<u32>) -> Option<f64> {
    container["host_cpu_percent"]
        .as_f64()
        .or_else(|| {
            // Earlier agent samples stored CPU usage in logical-core units.
            let cores = logical_cpus.filter(|count| *count > 0)?;
            Some(container["cpu"].as_f64()? / f64::from(cores))
        })
        .filter(|percent| (0.0..=100.0).contains(percent))
}

fn combined_rates(first: Option<f64>, second: Option<f64>) -> Option<f64> {
    first.into_iter().chain(second).reduce(|a, b| a + b)
}

// CPU, memory, network and disk I/O have independent rankings.
fn top_docker_metrics(rows: &[(&str, [Option<f64>; 4])]) -> Vec<[bool; 4]> {
    let mut selected = vec![[false; 4]; rows.len()];
    for metric in 0..4 {
        let mut ordered = rows
            .iter()
            .enumerate()
            .filter_map(|(index, (id, values))| {
                values[metric]
                    .filter(|value| value.is_finite())
                    .map(|value| (index, id, value))
            })
            .collect::<Vec<_>>();
        ordered.sort_unstable_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.1.cmp(b.1)));
        for (index, _, _) in ordered.into_iter().take(DOCKER_CHART_LIMIT) {
            selected[index][metric] = true;
        }
    }
    selected
}

/// Keep the top containers for each requested Docker history measurement on
/// the agent. Older CPU samples may need the server's logical CPU count.
pub fn limit_docker_history(sample: &mut wire::MetricBatch) {
    let legacy_cpu = sample
        .containers
        .iter()
        .any(|row| row.host_cpu_percent.is_none() && row.cpu_percent.is_some());
    let selected = {
        let metrics = sample
            .containers
            .iter()
            .map(|row| {
                let network = row.network.iter().flat_map(|network| &network.interfaces);
                let rx = network
                    .clone()
                    .filter_map(|link| link.receive_bytes_per_second)
                    .filter(|value| value.is_finite())
                    .reduce(|a, b| a + b);
                let tx = network
                    .filter_map(|link| link.transmit_bytes_per_second)
                    .filter(|value| value.is_finite())
                    .reduce(|a, b| a + b);
                (
                    row.docker_id.as_str(),
                    [
                        row.host_cpu_percent
                            .filter(|value| (0.0..=100.0).contains(value)),
                        row.memory.map(|memory| memory.used_bytes as f64),
                        combined_rates(rx, tx),
                        row.disk_io
                            .map(|disk| disk.read_bytes_per_second + disk.write_bytes_per_second),
                    ],
                )
            })
            .collect::<Vec<_>>();
        top_docker_metrics(&metrics)
    };
    let mut selected = selected.into_iter();
    sample.containers.retain_mut(|row| {
        let keep = selected.next().expect("selection for each container");
        if !keep[0] && !legacy_cpu {
            row.cpu_percent = None;
            row.host_cpu_percent = None;
        }
        if !keep[1] {
            row.memory = None;
        }
        if !keep[2] {
            row.network = None;
        }
        if !keep[3] {
            row.disk_io = None;
        }
        row.cpu_percent.is_some() || row.host_cpu_percent.is_some() || keep[1] || keep[2] || keep[3]
    });
}

/// Bound container statistics by their peak, keeping their exact sums and counts.
pub fn limit_docker_statistics(rows: &mut Vec<wire::MetricStatistic>) {
    if rows.len() <= DOCKER_CHART_LIMIT {
        return;
    }
    rows.sort_unstable_by(|a, b| b.peak.total_cmp(&a.peak).then_with(|| a.id.cmp(&b.id)));
    rows.truncate(DOCKER_CHART_LIMIT);
    rows.sort_unstable_by(|a, b| a.id.cmp(&b.id));
}

pub fn bandwidth_interface(link: &Value) -> bool {
    let Some(name) = link["name"].as_str() else {
        return false;
    };

    bandwidth_interface_name(name)
}

pub fn bandwidth_interface_name(name: &str) -> bool {
    !["lo", "docker", "br-", "veth", "bond", "cali"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

pub(crate) fn process_chart_rows(peaks: wire::ProcessPeaks, start: i64, end: i64) -> Vec<Value> {
    peaks
        .rows
        .into_iter()
        .filter_map(|row| {
            let peak = row.peak?;
            let at = row.peak_at_millis?;
            (row.value.is_finite()
                && row.value >= 0.0
                && peak.is_finite()
                && peak > 0.0
                && (start..end).contains(&at))
            .then(|| {
                json!({
                    "pid":row.pid,"name":row.name,"average":row.value,"peak":peak,"peak_at":at
                })
            })
        })
        .take(PROCESS_CHART_LIMIT)
        .collect()
}

pub(crate) fn statistics_frame(
    bucket: wire::MetricBucket,
    window: &Window,
    process_series: Option<Series>,
    docker: bool,
) -> Option<Value> {
    let start = bucket.start_millis;
    let step = i64::from(window.step) * 1000;
    if !(window.start..window.end).contains(&start)
        || (start - window.start) % step != 0
        || bucket.rows.len() > 500
    {
        return None;
    }
    let mut rows = bucket
        .rows
        .into_iter()
        .filter(|row| {
            row.count > 0
                && row.sum.is_finite()
                && row.sum >= 0.0
                && row.peak.is_finite()
                && row.peak >= 0.0
                && !row.id.is_empty()
                && (start..start + step).contains(&row.peak_at_millis)
        })
        .collect::<Vec<_>>();
    if docker {
        limit_docker_statistics(&mut rows);
    }
    let rows = rows
        .into_iter()
        .map(|row| {
            json!([
                row.id,
                row.name,
                row.sum / f64::from(row.count),
                row.peak,
                row.peak_at_millis,
                row.count
            ])
        })
        .collect::<Vec<_>>();
    let mut frame = json!({"time": DateTime::from_timestamp_millis(start)?, "statistics":rows});
    if let (Some(series), Some(peaks)) = (process_series, bucket.process_rankings) {
        let key = if series == Series::Cpu {
            "cpu"
        } else {
            "memory"
        };
        frame["process_rankings"] = json!({(key): process_chart_rows(peaks, start, start + step)});
    }
    Some(frame)
}

pub fn sum_rates<'a>(links: impl Iterator<Item = &'a Value>, field: &str) -> Option<f64> {
    links
        .filter_map(|link| link[field].as_f64())
        .reduce(|total, rate| total + rate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_host_frames_include_optional_process_rankings_without_changing_metrics() {
        let observed = DateTime::from_timestamp_millis(30_000).unwrap();
        let mut batch = wire::MetricBatch {
            host: Some(wire::HostMetrics {
                cpu_percent: Some(42.0),
                ..Default::default()
            }),
            ..Default::default()
        };
        let legacy = frame(
            &crate::telemetry::metric_data(batch.clone(), observed),
            None,
            Fields::Host,
        );
        batch.host.as_mut().unwrap().process_rankings = Some(wire::ProcessChartRankings {
            cpu: Some(wire::ProcessPeaks {
                rows: vec![wire::ProcessPeak {
                    pid: 9,
                    name: "worker".into(),
                    value: 20.0,
                    peak: Some(20.0),
                    peak_at_millis: Some(30_100),
                }],
            }),
            memory: Some(wire::ProcessPeaks { rows: vec![] }),
            ..Default::default()
        });
        let sample = crate::telemetry::metric_data(batch, observed);
        let mut updated = frame(&sample, None, Fields::Host);
        let rankings = updated
            .as_object_mut()
            .unwrap()
            .remove("process_rankings")
            .unwrap();
        assert_eq!(
            rankings,
            json!({"cpu":[{"pid":9,"name":"worker","average":20.0,"peak":20.0,"peak_at":30_100}],"memory":[]})
        );
        assert_eq!(updated, legacy);
        assert!(
            frame(&sample, None, Fields::Docker)
                .get("process_rankings")
                .is_none()
        );
        assert!(
            frame(&sample, None, Fields::Full)
                .get("process_rankings")
                .is_none()
        );
    }

    #[test]
    fn scoped_history_keeps_only_the_requested_chart_measurements() {
        let sample = wire::MetricBatch {
            host: Some(wire::HostMetrics {
                cpu_percent: Some(23.0),
                memory: Some(wire::MemoryMetrics {
                    used_bytes: 64,
                    capacity_bytes: 128,
                }),
                temperatures: vec![wire::TemperatureSensor {
                    id: "cpu".into(),
                    name: "CPU".into(),
                    celsius: 55.0,
                }],
                ..Default::default()
            }),
            containers: vec![wire::ContainerMetrics {
                docker_id: "worker".into(),
                host_cpu_percent: Some(5.0),
                memory: Some(wire::MemoryMetrics {
                    used_bytes: 16,
                    capacity_bytes: 128,
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut cpu = sample.clone();
        Series::Cpu.retain(&mut cpu, None);
        assert!(cpu.containers.is_empty());
        let data = crate::telemetry::metric_data(cpu, DateTime::UNIX_EPOCH);
        assert_eq!(
            Series::Cpu.frame(&data, None, Fields::Host),
            json!({
                "time": data["observed_at"], "cpu": 23.0
            })
        );

        let mut docker = sample;
        Series::DockerMemory.retain(&mut docker, None);
        assert!(docker.host.is_none());
        let data = crate::telemetry::metric_data(docker, DateTime::UNIX_EPOCH);
        let chart = Series::DockerMemory.frame(&data, None, Fields::Docker);
        assert_eq!(
            chart["containers"][0],
            json!(["worker", null, null, 16, null, null, null, null])
        );
    }

    #[test]
    fn mobile_chart_fields_keep_measurements_for_each_screen() {
        let sample = json!({
            "observed_at":"2026-01-01T00:00:00Z", "docker_available":true,
            "host":{
                "cpu":25.0,"root_disk":{"read_rate":12},
                "temperatures":[{"id":"cpu","name":"CPU","celsius":45}],
                "network":[{"name":"eth0","receive_rate":10}]
            },
            "containers":[{"id":"container","name":"worker","host_cpu_percent":8.0}]
        });
        let full = frame(&sample, None, Fields::Full);
        let host = frame(&sample, None, Fields::Host);
        let docker = frame(&sample, None, Fields::Docker);
        for field in ["time", "cpu", "disk_io", "temperatures", "bandwidth"] {
            assert_eq!(host[field], full[field]);
        }
        for field in ["containers", "network", "disk"] {
            assert!(host.get(field).is_none());
        }
        assert_eq!(
            docker,
            json!({
                "time":full["time"], "containers":full["containers"], "docker_available":true
            })
        );
    }

    #[test]
    fn docker_charts_rank_each_metric_independently_and_keep_legacy_row_shape() {
        let batch = wire::MetricBatch {
            containers: (0..40)
                .map(|i| wire::ContainerMetrics {
                    docker_id: format!("container-{i:02}"),
                    host_cpu_percent: Some(f64::from(i)),
                    memory: Some(wire::MemoryMetrics {
                        used_bytes: 40 - i as u64,
                        capacity_bytes: 100,
                    }),
                    network: Some(wire::NetworkMetrics {
                        interfaces: vec![wire::InterfaceMetrics {
                            receive_bytes_per_second: Some(f64::from(i)),
                            transmit_bytes_per_second: Some(1.0),
                            ..Default::default()
                        }],
                    }),
                    disk_io: Some(wire::DiskRates {
                        read_bytes_per_second: f64::from(40 - i),
                        write_bytes_per_second: 0.0,
                    }),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let sample = crate::telemetry::metric_data(batch.clone(), DateTime::UNIX_EPOCH);
        let chart = frame(&sample, None, Fields::MobileDocker);
        let rows = chart["containers"].as_array().unwrap();
        assert_eq!(rows.len(), 40);
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row.as_array().unwrap().len(), 8);
            assert_eq!(row[2].is_number(), i >= 20);
            assert_eq!(row[3].is_number(), i < 20);
            assert_eq!(row[4].is_number(), i >= 20);
            assert_eq!(row[5].is_number(), i >= 20);
            assert_eq!(row[6].is_number(), i < 20);
            assert_eq!(row[7].is_number(), i < 20);
        }
        assert_eq!(rows[39][2], 39.0);
        assert_eq!(rows[0][3], 40);
        assert_eq!(rows[39][4], 39.0);
        assert_eq!(rows[0][6], 40.0);
        assert_eq!(frame(&sample, None, Fields::Full)["containers"][0][2], 0.0);

        let mut compacted = batch;
        limit_docker_history(&mut compacted);
        let compacted = crate::telemetry::metric_data(compacted, DateTime::UNIX_EPOCH);
        assert_eq!(frame(&compacted, None, Fields::MobileDocker), chart);
        assert_eq!(
            frame(&sample, None, Fields::Docker)["containers"][0][2],
            0.0
        );
    }

    #[test]
    fn older_agents_with_large_statistics_and_process_rankings_are_bounded() {
        let window = Window {
            start: 30_000,
            end: 60_000,
            step: 30,
        };
        let bucket = wire::MetricBucket {
            start_millis: window.start,
            rows: (1..=40)
                .map(|i| wire::MetricStatistic {
                    id: format!("container-{i:02}"),
                    name: Some(format!("worker-{i}")),
                    sum: f64::from(i),
                    count: 2,
                    peak: f64::from(i),
                    peak_at_millis: window.start,
                })
                .collect(),
            process_rankings: Some(wire::ProcessPeaks {
                rows: (1..=40)
                    .rev()
                    .map(|i| wire::ProcessPeak {
                        pid: i,
                        name: format!("worker-{i}"),
                        value: f64::from(i) / 2.0,
                        peak: Some(f64::from(i)),
                        peak_at_millis: Some(window.start),
                    })
                    .collect(),
            }),
        };
        let docker = statistics_frame(bucket.clone(), &window, None, true).unwrap();
        let rows = docker["statistics"].as_array().unwrap();
        assert_eq!(rows.len(), DOCKER_CHART_LIMIT);
        assert_eq!(
            rows[0],
            json!(["container-21", "worker-21", 10.5, 21.0, 30_000, 2])
        );
        assert_eq!(rows[19][0], "container-40");
        let host = statistics_frame(bucket, &window, Some(Series::Cpu), false).unwrap();
        let processes = host["process_rankings"]["cpu"].as_array().unwrap();
        assert_eq!(processes.len(), PROCESS_CHART_LIMIT);
        assert_eq!(
            processes[0],
            json!({"pid":40,"name":"worker-40","average":20.0,"peak":40.0,"peak_at":30_000})
        );
        assert_eq!(processes[19]["pid"], 21);
    }

    #[test]
    fn chart_frames_use_the_host_cpu_scale_for_new_and_legacy_samples() {
        let persisted = json!({"containers":[
            {"id":"new", "cpu":100.0, "host_cpu_percent":25.0},
            {"id":"old", "cpu":100.0},
            {"id":"idle", "cpu":0.0, "host_cpu_percent":0.0},
            {"id":"invalid", "cpu":500.0, "host_cpu_percent":125.0}
        ]});
        let with_capacity = frame(&persisted, Some(4), Fields::Full);
        assert_eq!(with_capacity["containers"][0][2], json!(25.0));
        assert_eq!(with_capacity["containers"][1][2], json!(25.0));
        assert_eq!(with_capacity["containers"][2][2], json!(0.0));
        assert!(with_capacity["containers"][3][2].is_null());
        assert!(frame(&persisted, None, Fields::Full)["containers"][1][2].is_null());
    }

    #[test]
    fn bandwidth_combines_one_way_and_bidirectional_host_traffic() {
        let sample = json!({"host": {"network": [
            {"name": "eth0", "received": 100, "transmitted": 100, "receive_rate": 12, "transmit_rate": 4},
            {"name": "wlan0", "received": 100, "transmitted": 100, "receive_rate": 8},
            {"name": "docker0", "received": 100, "transmitted": 100, "receive_rate": 50, "transmit_rate": 50},
            {"name": "eth1", "received": 100, "transmitted": 0, "receive_rate": 40},
            {"name": "eth2", "received": 0, "transmitted": 100, "transmit_rate": 7},
        ]}});
        assert_eq!(
            frame(&sample, None, Fields::Full)["bandwidth"],
            json!({"receive_rate": 60.0, "transmit_rate": 11.0})
        );
    }

    #[test]
    fn chart_frames_keep_sensor_readings_and_disk_rates_without_inventing_legacy_rates() {
        use crate::{protocol as wire, telemetry::metric_data};

        let batch = wire::MetricBatch {
            host: Some(wire::HostMetrics {
                temperatures: vec![wire::TemperatureSensor {
                    id: "cpu".into(),
                    name: "CPU".into(),
                    celsius: -2.5,
                }],
                root_disk: Some(wire::DiskRates {
                    read_bytes_per_second: 20.0,
                    write_bytes_per_second: 30.0,
                }),
                ..Default::default()
            }),
            containers: vec![
                wire::ContainerMetrics {
                    docker_id: "new".into(),
                    disk_io: Some(wire::DiskRates {
                        read_bytes_per_second: 0.0,
                        write_bytes_per_second: 30.0,
                    }),
                    ..Default::default()
                },
                wire::ContainerMetrics {
                    docker_id: "legacy".into(),
                    block_io: Some(wire::BlockIoMetrics {
                        read_bytes: 5000,
                        write_bytes: 1200,
                    }),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let sample = metric_data(batch, DateTime::UNIX_EPOCH);
        let chart = frame(&sample, None, Fields::Full);
        assert_eq!(
            chart["temperatures"],
            json!([{"id":"cpu","name":"CPU","celsius":-2.5}])
        );
        assert_eq!(
            chart["disk_io"],
            json!({"read_rate":20.0,"write_rate":30.0})
        );
        assert_eq!(chart["containers"][0][6], 0.0);
        assert_eq!(chart["containers"][0][7], 30.0);
        assert!(chart["containers"][1][6].is_null());
        assert!(chart["containers"][1][7].is_null());
    }

    #[test]
    fn gpu_chart_frames_keep_zero_and_missing_readings_distinct() {
        use crate::{protocol as wire, telemetry::metric_data};

        let sample = |gpus| {
            let batch = wire::MetricBatch {
                host: Some(wire::HostMetrics {
                    gpus,
                    ..Default::default()
                }),
                ..Default::default()
            };
            frame(
                &metric_data(batch, DateTime::UNIX_EPOCH),
                None,
                Fields::Full,
            )
        };
        assert_eq!(sample(vec![])["gpus"], json!([]));
        let chart = sample(vec![wire::GpuMetrics {
            id: "gpu".into(),
            name: "GPU".into(),
            utilization_percent: Some(0.0),
            supported: vec![wire::GpuMetric::Temperature as i32],
            ..Default::default()
        }]);
        let gpu = &chart["gpus"][0];
        assert_eq!(gpu["utilization_percent"], 0.0);
        assert!(gpu["temperature_celsius"].is_null());
        assert_eq!(gpu["supported"], json!(["utilization", "temperature"]));
    }
}
