use chrono::{DateTime, Utc};
use serde_json::{Value, json};

pub fn widget_snapshot(
    servers: &[Value],
    uptime: Value,
    recent: Vec<(String, DateTime<Utc>)>,
    alerts_today: i64,
) -> Value {
    let mut online = 0;
    let mut offline = 0;
    let mut pending = 0;
    let mut paused = 0;
    let mut cpu = 0.0;
    let mut cpu_reporting = 0;
    let mut memory = Capacity::default();
    let mut storage = Capacity::default();
    for server in servers {
        if server["enabled"] == false {
            paused += 1;
        } else if server["online"] == true {
            online += 1;
            if let Some(percent) = server["cpu"].as_f64().filter(|p| (0.0..=100.0).contains(p)) {
                cpu += percent;
                cpu_reporting += 1;
            }
            memory.add(&server["memory"]);
            storage.add(&server["storage"]);
        } else if server["last_seen_at"]
            .as_str()
            .is_some_and(|time| !time.is_empty())
        {
            offline += 1;
        } else {
            pending += 1;
        }
    }
    let recent: Vec<_> = recent
        .into_iter()
        .filter_map(|(source, at)| {
            matches!(source.as_str(), "SERVER" | "UPTIME")
                .then(|| json!({"source": source, "at": at.timestamp_millis()}))
        })
        .collect();
    json!({
        "servers": {"total": servers.len(), "online": online, "offline": offline, "paused": paused, "pending": pending},
        "uptime": uptime,
        "resources": {
            "cpu": (cpu_reporting > 0).then(|| (cpu / f64::from(cpu_reporting)).round() as u8),
            "memory": memory.percent(), "storage": storage.percent(),
        },
        "alerts_today": alerts_today,
        "recent": recent,
    })
}

#[derive(Default)]
struct Capacity {
    used: f64,
    total: f64,
}

impl Capacity {
    fn add(&mut self, metric: &Value) {
        if let (Some(used), Some(total)) = (metric["used"].as_f64(), metric["capacity"].as_f64())
            && total > 0.0
            && (0.0..=total).contains(&used)
        {
            self.used += used;
            self.total += total;
        }
    }

    fn percent(&self) -> Option<u8> {
        (self.total > 0.0).then(|| (self.used / self.total * 100.0).round() as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fleet_projection_uses_online_samples_and_omits_identifiers() {
        let servers = [
            json!({"name":"private-a","online":true,"cpu":20,"memory":{"used":1,"capacity":2}}),
            json!({"name":"private-b","online":true,"cpu":64,"memory":{"used":1,"capacity":8},"storage":{"path":"/private","used":40,"capacity":50}}),
            json!({"name":"private-c","online":false,"last_seen_at":"previous","cpu":90}),
            json!({"name":"private-d","online":false,"enabled":false}),
        ];
        let summary = widget_snapshot(&servers, json!({}), vec![("SERVER".into(), Utc::now())], 1);
        assert_eq!(
            summary["servers"],
            json!({"total":4,"online":2,"offline":1,"paused":1,"pending":0})
        );
        assert_eq!(
            summary["resources"],
            json!({"cpu":42,"memory":20,"storage":80})
        );
        assert_eq!(summary["recent"][0]["source"], "SERVER");
        assert_eq!(summary["recent"][0].as_object().unwrap().len(), 2);
        assert!(!summary.to_string().contains("private"));
    }
}
