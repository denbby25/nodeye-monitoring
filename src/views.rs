//! Shared live dashboard and inventory projections.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    charts::container_cpu_percent,
    docker::{Inventory, InventoryPage},
    gateway::LiveInventory,
};

pub fn agent_data_snapshot(gateway: &crate::gateway::Gateway, mut servers: Vec<Value>) -> Value {
    let connected = gateway.online();
    for server in &mut servers {
        let id = server["id"]
            .as_str()
            .and_then(|id| Uuid::parse_str(id).ok());
        let online = server["online"] == true && id.is_some_and(|id| connected.contains(&id));
        server["online"] = json!(online);
        server["supported"] = json!(online && id.is_some_and(|id| gateway.reports_agent_data(id)));
    }
    json!({"servers":servers})
}

pub fn mobile_projection(query: Option<&str>) -> bool {
    query.is_some_and(|query| query.split('&').any(|item| item == "projection=mobile"))
}

pub fn mobile_server_metrics(host: &Value) -> Value {
    select_fields(
        host,
        &[
            "memory",
            "swap",
            "uptime_seconds",
            "addresses",
            "filesystems",
            "gpus",
        ],
    )
}

pub fn mobile_docker_server(server: &Value) -> Value {
    json!({"id":server["id"],"online":server["online"],"host":{"engine":server["host"]["engine"]}})
}

pub fn mobile_docker_summary(summary: &Value) -> Value {
    if summary.is_null() {
        return Value::Null;
    }
    let mut result = select_fields(summary, &["running", "unhealthy", "total", "updates"]);
    for kind in ["images", "volumes"] {
        result[kind] = select_fields(&summary[kind], &["unused"]);
    }
    result
}

pub fn mobile_docker_inventory(mut data: Value, kind: &Inventory) -> Value {
    if let Some(items) = data.get_mut("items").and_then(Value::as_array_mut) {
        for item in items {
            *item = match kind {
                Inventory::Images => {
                    select_fields(item, &["id", "name", "size", "update_available"])
                }
                Inventory::Containers => item.take(),
                Inventory::Volumes => select_fields(
                    item,
                    &["id", "name", "mountpoint", "driver", "containers", "size"],
                ),
                Inventory::Networks => {
                    let mut network = select_fields(item, &["id", "name", "driver"]);
                    if let Some(pools) = item["pools"].as_array() {
                        network["pools"] = Value::Array(
                            pools
                                .iter()
                                .map(|pool| select_fields(pool, &["subnet"]))
                                .collect(),
                        );
                    }
                    network
                }
            };
        }
    }
    data
}

fn select_fields(value: &Value, fields: &[&str]) -> Value {
    if value.is_null() {
        return Value::Null;
    }
    Value::Object(
        fields
            .iter()
            .filter_map(|&field| {
                value
                    .get(field)
                    .map(|value| (field.to_owned(), value.clone()))
            })
            .collect(),
    )
}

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
    project_container_rows(sources, container, false, "", None).0
}

pub fn docker_container_inventory(
    server: Option<ContainerServer<'_>>,
    inventory: Option<&LiveInventory>,
    mobile: bool,
    search: &str,
) -> (Vec<Value>, bool) {
    let (mut items, _) = project_container_rows(server.zip(inventory), None, mobile, search, None);
    let limited = items.len() > 500;
    items.truncate(500);
    (items, limited)
}

pub fn docker_container_page(
    server: ContainerServer<'_>,
    inventory: Option<&LiveInventory>,
    mobile: bool,
    search: &str,
    pagination: Option<InventoryPage>,
    container: Option<&str>,
    sample: Option<&Value>,
) -> Value {
    let (mut items, page) = project_container_rows(
        Some(server).zip(inventory),
        container,
        mobile,
        search,
        pagination,
    );
    if let Some((page, more)) = page {
        if mobile && container.is_none() {
            // Inventory cards need readings for their rows even outside the chart rankings.
            let logical_cpus = inventory
                .and_then(|inventory| inventory.data["docker_host"]["cpus"].as_u64())
                .and_then(|count| u32::try_from(count).ok());
            let measurements: HashMap<_, _> = sample
                .filter(|_| server.fresh)
                .and_then(|sample| sample["containers"].as_array())
                .into_iter()
                .flatten()
                .filter_map(|row| Some((row["id"].as_str()?, row)))
                .collect();
            for item in &mut items {
                let measurement = item["id"]
                    .as_str()
                    .and_then(|id| measurements.get(id))
                    .copied()
                    .unwrap_or(&Value::Null);
                item["usage"] = json!({
                    "cpu": container_cpu_percent(measurement, logical_cpus),
                    "memory": measurement["memory"]["used"],
                });
            }
        }
        return json!({"items":items,"page":page,"has_more":more});
    }
    let limited = items.len() > 500;
    items.truncate(500);
    json!({"items":items,"limited":limited})
}

pub fn inventory_item_matches(item: &Value, fields: &[&str], search: &str) -> bool {
    search.is_empty()
        || fields.iter().any(|field| {
            item[*field]
                .as_str()
                .is_some_and(|value| value.to_lowercase().contains(search))
        })
}

fn project_container_rows<'a>(
    sources: impl IntoIterator<Item = (ContainerServer<'a>, &'a LiveInventory)>,
    container: Option<&str>,
    mobile: bool,
    search: &str,
    pagination: Option<InventoryPage>,
) -> (Vec<Value>, Option<(u32, bool)>) {
    let mut rows: Vec<_> = sources
        .into_iter()
        .flat_map(|(server, inventory)| {
            inventory.data["containers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(move |item| container.is_none_or(|id| item["id"] == id))
                .filter(move |item| inventory_item_matches(item, &["id", "name", "image"], search))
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
    let (range, page) = match pagination {
        Some(pagination) => {
            let (range, page, more) = pagination.rows(rows.len());
            (range, Some((page, more)))
        }
        None => (0..rows.len().min(LIMIT), None),
    };
    if rows.len() > range.end {
        rows.select_nth_unstable_by(range.end, compare);
        rows.truncate(range.end);
    }
    rows.sort_unstable_by(compare);
    let items = rows
        .into_iter()
        .skip(range.start)
        .map(|(server, item)| {
            let mut row = if mobile {
                select_fields(
                    item,
                    &[
                        "id",
                        "name",
                        "image",
                        "nodeye_agent",
                        "state",
                        "health",
                        "started_at",
                        "ports",
                    ],
                )
            } else {
                let mut row = item.clone();
                row["agent"] = json!(server.id);
                row["server_name"] = json!(server.name);
                row
            };
            row["image_update"] = json!(server.image_update(item));
            row["fresh"] = json!(server.fresh);
            row
        })
        .collect();
    (items, page)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_search_matches_inventory_fields_before_truncating_containers() {
        let mut containers: Vec<_> = (0..500)
            .map(|id| json!({"id":id.to_string(),"name":format!("worker-{id}")}))
            .collect();
        containers.push(json!({"id":"501","name":"z-service","image":"Example/Reports"}));
        let inventory = LiveInventory {
            data: json!({"containers":containers}),
            resource_revision: Uuid::new_v4(),
        };
        let updates = HashMap::new();
        let server = ContainerServer {
            id: Uuid::new_v4(),
            name: "server",
            fresh: true,
            updates: &updates,
        };
        let (items, limited) = docker_container_inventory(Some(server), Some(&inventory), true, "");
        assert_eq!(items.len(), 500);
        assert!(limited);
        let (items, limited) =
            docker_container_inventory(Some(server), Some(&inventory), true, "example/reports");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["id"], "501");
        assert!(!limited);
        let first = serde_json::from_value(json!({"page":1})).unwrap();
        let first =
            docker_container_page(server, Some(&inventory), true, "", Some(first), None, None);
        assert_eq!(first["items"].as_array().unwrap().len(), 25);
        assert_eq!(first["has_more"], true);
        let last = serde_json::from_value(json!({"page":21})).unwrap();
        let last =
            docker_container_page(server, Some(&inventory), true, "", Some(last), None, None);
        assert_eq!(last["items"].as_array().unwrap().len(), 1);
        assert_eq!(last["items"][0]["id"], "501");
        assert_eq!(last["has_more"], false);
        assert!(inventory_item_matches(
            &json!({"name":"Example/Reports:latest"}),
            &["id", "name"],
            "reports"
        ));
        assert!(inventory_item_matches(
            &json!({"id":"sha256:ABCDEF"}),
            &["id", "name"],
            "cdef"
        ));
    }

    #[test]
    fn mobile_container_page_includes_usage_outside_the_chart_rankings() {
        use crate::charts::{Fields, frame};

        let inventory = LiveInventory {
            data: json!({
                "docker_host":{"cpus":4},
                "containers": (0..26).map(|id| json!({"id":format!("{id:02}"),"name":format!("worker-{id:02}")})).collect::<Vec<_>>(),
            }),
            resource_revision: Uuid::new_v4(),
        };
        let sample = json!({
            "containers": (1..26).map(|id| json!({
                "id":format!("{id:02}"),"cpu":id * 4,"memory":{"used":id * 1000},
            })).collect::<Vec<_>>(),
        });
        let server = ContainerServer {
            id: Uuid::new_v4(),
            name: "server",
            fresh: true,
            updates: &HashMap::new(),
        };
        let chart = frame(&sample, Some(4), Fields::MobileDocker);
        assert!(
            chart["containers"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row[0] != "01")
        );
        let page = serde_json::from_value(json!({"page":1})).unwrap();
        let mobile = docker_container_page(
            server,
            Some(&inventory),
            true,
            "",
            Some(page),
            None,
            Some(&sample),
        );
        assert_eq!(
            mobile["items"][0]["usage"],
            json!({"cpu":null,"memory":null})
        );
        assert_eq!(
            mobile["items"][1]["usage"],
            json!({"cpu":1.0,"memory":1000})
        );
        assert_eq!(mobile["has_more"], true);
        let web = docker_container_page(
            server,
            Some(&inventory),
            false,
            "",
            Some(page),
            None,
            Some(&sample),
        );
        assert!(web["items"][1].get("usage").is_none());
        let legacy = docker_container_page(
            server,
            Some(&inventory),
            true,
            "",
            None,
            None,
            Some(&sample),
        );
        assert!(legacy["items"][1].get("usage").is_none());
    }

    #[test]
    fn mobile_network_inventory_keeps_the_displayed_subnet_and_missing_inventory() {
        let fixture = json!({"limited":true,"items":[{
            "id":"bridge","name":"bridge","driver":"bridge","scope":"local",
            "pools":[{"subnet":"172.17.0.0/16","gateway":"172.17.0.1"}]
        }]});
        assert_eq!(
            mobile_docker_inventory(fixture, &Inventory::Networks),
            json!({"limited":true,"items":[{
                "id":"bridge","name":"bridge","driver":"bridge",
                "pools":[{"subnet":"172.17.0.0/16"}]
            }]})
        );
        assert_eq!(
            mobile_docker_inventory(Value::Null, &Inventory::Images),
            Value::Null
        );
    }
}
