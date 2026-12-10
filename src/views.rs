//! Shared live dashboard and inventory projections.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::gateway::LiveInventory;

fn network_rates(network: &Value) -> Value {
    let Some(links) = network.as_array() else {
        return Value::Null;
    };
    let eligible = links.iter().filter(|link| {
        crate::charts::bandwidth_interface(link)
            && link["received"].as_u64().is_some_and(|bytes| bytes > 0)
            && link["transmitted"].as_u64().is_some_and(|bytes| bytes > 0)
    });
    json!({
        "receive_rate":crate::charts::sum_rates(eligible.clone(), "receive_rate"),
        "transmit_rate":crate::charts::sum_rates(eligible, "transmit_rate")
    })
}

fn storage_summary(filesystems: &Value) -> Value {
    let Some(disks) = filesystems.as_array().filter(|disks| !disks.is_empty()) else {
        return Value::Null;
    };
    let sum = |field: &str| {
        disks
            .iter()
            .filter_map(|disk| disk[field].as_u64().map(u128::from))
            .reduce(|total, bytes| total + bytes)
            .map(|total| {
                serde_json::Number::from_u128(total).unwrap_or_else(|| {
                    serde_json::Number::from_f64(total as f64).expect("finite byte count")
                })
            })
    };
    json!({
        "path":(disks.len() == 1).then(|| &disks[0]["path"]),
        "disks":disks.len(),
        "used":sum("used"),
        "capacity":sum("capacity"),
        "available":sum("available"),
    })
}

pub fn server_row(
    server: &mut Value,
    connected: bool,
    sample: Option<&Value>,
    inventory: Option<&Value>,
    include_storage: bool,
) {
    let online = connected && server["online"] == true;
    let host = sample.map_or(&Value::Null, |sample| &sample["host"]);
    server["online"] = json!(online);
    server["cpu"] = host["cpu"].clone();
    server["memory"] = host["memory"].clone();
    server["uptime_seconds"] = if online {
        host["uptime_seconds"].clone()
    } else {
        Value::Null
    };
    server["network_rates"] = if online {
        network_rates(&host["network"])
    } else {
        Value::Null
    };
    if include_storage {
        server["ip_address"] = host["addresses"][0]["address"].clone();
        server["load"] = if online {
            host["load"].clone()
        } else {
            Value::Null
        };
        server["storage"] = storage_summary(&host["filesystems"]);
    }
    server["host"] = inventory.map_or(Value::Null, |value| value["docker_host"].clone());
    server["containers"] = json!(
        inventory
            .and_then(|value| value["containers"].as_array())
            .map_or(0, Vec::len)
    );
}

pub fn display_timestamp(value: &Value, zone: Tz) -> Value {
    json!(
        value
            .as_str()
            .and_then(|value| value.parse::<DateTime<Utc>>().ok())
            .map(|instant| crate::time_zone::display(instant, zone))
    )
}

pub fn docker_summary(
    server: Option<ContainerServer<'_>>,
    inventory: Option<&LiveInventory>,
    updates_checked_at: Value,
) -> Value {
    if inventory.is_none() && updates_checked_at.is_null() {
        return Value::Null;
    }
    let items = inventory.and_then(|inventory| inventory.data["containers"].as_array());
    let updates = server.zip(items).map(|(server, items)| {
        items
            .iter()
            .filter(|item| server.image_update(item))
            .count()
    });
    json!({
        "images":inventory.map(|inventory| &inventory.data["resources"]["images_usage"]),
        "volumes":inventory.map(|inventory| &inventory.data["resources"]["volumes_usage"]),
        "running":items.map(|items| items.iter().filter(|item| item["state"] == "running").count()),
        "unhealthy":items.map(|items| items.iter().filter(|item| item["health"] == "unhealthy").count()),
        "total":items.map(Vec::len),
        "updates":updates,
        "updates_checked_at":updates_checked_at,
    })
}

pub fn container_rows<'a>(
    sources: impl IntoIterator<Item = (ContainerServer<'a>, &'a LiveInventory)>,
    container: Option<&str>,
) -> Vec<Value> {
    let mut rows: Vec<_> = sources
        .into_iter()
        .flat_map(|(server, inventory)| {
            inventory.data["containers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(move |item| container.is_none_or(|id| item["id"] == id))
                .map(move |item| (server, item))
        })
        .collect();
    let compare = |(a, left): &(ContainerServer<'_>, &Value),
                   (b, right): &(ContainerServer<'_>, &Value)| {
        (a.name, left["name"].as_str(), a.id, left["id"].as_str()).cmp(&(
            b.name,
            right["name"].as_str(),
            b.id,
            right["id"].as_str(),
        ))
    };
    // Keep one extra row so clients can tell whether the 500-row list was truncated.
    const LIMIT: usize = 501;
    if rows.len() > LIMIT {
        rows.select_nth_unstable_by(LIMIT, compare);
        rows.truncate(LIMIT);
    }
    rows.sort_unstable_by(compare);
    rows.into_iter()
        .map(|(server, item)| {
            let mut row = item.clone();
            row["agent"] = json!(server.id);
            row["server_name"] = json!(server.name);
            row["image_update"] = json!(server.image_update(item));
            row["fresh"] = json!(server.fresh);
            row
        })
        .collect()
}

#[derive(Clone, Copy)]
pub struct ContainerServer<'a> {
    pub id: Uuid,
    pub name: &'a str,
    pub fresh: bool,
    pub updates: &'a HashMap<String, String>,
}

impl ContainerServer<'_> {
    fn image_update(&self, item: &Value) -> bool {
        item["id"]
            .as_str()
            .and_then(|id| self.updates.get(id))
            .is_some_and(|reference| item["image"].as_str() == Some(reference.as_str()))
    }
}
