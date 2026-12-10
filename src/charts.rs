use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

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
    ) -> Vec<Value> {
        samples
            .into_iter()
            .filter(|sample| {
                sample["observed_at"]
                    .as_str()
                    .and_then(|time| DateTime::parse_from_rfc3339(time).ok())
                    .is_some_and(|time| time.timestamp_millis() >= self.start)
            })
            .map(|sample| frame(&sample, logical_cpus))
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

pub fn frame(sample: &Value, logical_cpus: Option<u32>) -> Value {
    let host = &sample["host"];
    let root = host["filesystems"].as_array().and_then(|disks| {
        disks.iter().find(|disk| disk["path"] == "/").or_else(|| {
            // VM-backed agents can report a shared host filesystem in place of "/".
            (disks.len() == 1).then(|| &disks[0])
        })
    });
    let links = host["network"].as_array().into_iter().flatten();
    let eligible = links.clone().filter(|link| bandwidth_interface(link));
    let bandwidth = json!({
        "receive_rate": sum_rates(eligible.clone(), "receive_rate"),
        "transmit_rate": sum_rates(eligible, "transmit_rate"),
    });
    let network: Vec<_> = links
        .take(64)
        .map(|link| json!([link["name"], link["receive_rate"], link["transmit_rate"]]))
        .collect();
    let containers: Vec<_> = sample["containers"]
        .as_array()
        .into_iter()
        .flatten()
        .take(500)
        .map(|container| {
            let links = container["network"].as_array().into_iter().flatten();
            json!([
                container["id"],
                container["name"],
                container["host_cpu_percent"]
                    .as_f64()
                    .or_else(|| {
                        // Earlier agent samples stored CPU usage in logical-core units.
                        let cores = logical_cpus.filter(|count| *count > 0)?;
                        Some(container["cpu"].as_f64()? / f64::from(cores))
                    })
                    .filter(|percent| (0.0..=100.0).contains(percent)),
                container["memory"]["used"],
                sum_rates(links.clone(), "receive_rate"),
                sum_rates(links, "transmit_rate"),
            ])
        })
        .collect();
    json!({
        "time": sample["observed_at"],
        "cpu": host["cpu"], "memory": host["memory"], "swap": host["swap"], "disk": root,
        "disk_io": host["root_disk"], "load": host["load"],
        "network": network, "bandwidth": bandwidth, "containers": containers,
        "docker_available":sample["docker_available"]
    })
}

pub fn bandwidth_interface(link: &Value) -> bool {
    let Some(name) = link["name"].as_str() else {
        return false;
    };

    !["lo", "docker", "br-", "veth", "bond", "cali"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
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
    fn chart_frames_use_the_host_cpu_scale_for_new_and_legacy_samples() {
        let persisted = json!({"containers":[
            {"id":"new", "cpu":100.0, "host_cpu_percent":25.0},
            {"id":"old", "cpu":100.0},
            {"id":"idle", "cpu":0.0, "host_cpu_percent":0.0},
            {"id":"invalid", "cpu":500.0, "host_cpu_percent":125.0}
        ]});
        let with_capacity = frame(&persisted, Some(4));
        assert_eq!(with_capacity["containers"][0][2], json!(25.0));
        assert_eq!(with_capacity["containers"][1][2], json!(25.0));
        assert_eq!(with_capacity["containers"][2][2], json!(0.0));
        assert!(with_capacity["containers"][3][2].is_null());
        assert!(frame(&persisted, None)["containers"][1][2].is_null());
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
            frame(&sample, None)["bandwidth"],
            json!({"receive_rate": 60.0, "transmit_rate": 11.0})
        );
    }
}
