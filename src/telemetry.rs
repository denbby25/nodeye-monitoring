//! Normalize agent samples and inventory for monitoring clients.

use chrono::{DateTime, TimeDelta, Utc};
use prost_types::Timestamp;
use serde_json::{Value, json};

use crate::protocol as wire;

pub fn observed_at(timestamp: Option<Timestamp>, now: DateTime<Utc>) -> DateTime<Utc> {
    when(timestamp)
        .filter(|time| *time <= now + TimeDelta::minutes(1))
        .unwrap_or(now)
}

pub fn fresh(observed: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    observed >= now - TimeDelta::seconds(10)
}

pub fn metric_data(mut batch: wire::MetricBatch, observed: DateTime<Utc>) -> Value {
    let rankings = batch
        .host
        .as_mut()
        .and_then(|host| host.process_rankings.take());
    let mut data = json!({
        "observed_at": observed,
        "docker_available":batch.docker_inventory_available,
        "host": batch.host.map(|host| json!({
            "cpu":host.cpu_percent,"memory":memory(host.memory),"network":network(host.network),
            "uptime_seconds":host.uptime_seconds,
            "load":host.load.map(|load| json!({
                "one_minute":load.one_minute,"five_minutes":load.five_minutes,"fifteen_minutes":load.fifteen_minutes
            })),
            "swap":memory(host.swap),
            "root_disk":disk_rates(host.root_disk),
            "gpus":host.gpus.into_iter().take(16).filter_map(gpu).collect::<Vec<_>>(),
            "temperatures":host.temperatures.into_iter().take(128).filter_map(|sensor| {
                (!sensor.id.is_empty() && sensor.id.len() <= 512 && !sensor.name.is_empty()
                    && sensor.name.len() <= 192 && sensor.celsius.is_finite()).then(|| json!({
                    "id":sensor.id,"name":sensor.name,"celsius":sensor.celsius
                }))
            }).collect::<Vec<_>>(),
            "addresses":host.addresses.into_iter().take(32).filter_map(|item| {
                let address = item.address.parse::<std::net::IpAddr>().ok()?;
                (item.interface.len() <= 64).then(|| json!({
                    "interface":item.interface,"address":address.to_string()
                }))
            }).collect::<Vec<_>>(),
            "filesystems":host.filesystems.into_iter().map(|disk| json!({
                "path":disk.path,"capacity":disk.capacity_bytes,"used":disk.used_bytes,"available":disk.available_bytes
            })).collect::<Vec<_>>()
        })),
        "containers":batch.containers.into_iter().map(|item| json!({
            "id":item.docker_id,"name":item.name,"cpu":item.cpu_percent,"host_cpu_percent":item.host_cpu_percent,
            "memory":memory(item.memory),"network":network(item.network),
            "block_io":item.block_io.map(|io| json!({"read":io.read_bytes,"write":io.write_bytes})),
            "disk_io":disk_rates(item.disk_io)
        })).collect::<Vec<_>>()
    });
    if let Some(rankings) = rankings {
        let at = observed.timestamp_millis();
        let mut rows = serde_json::Map::new();
        for (key, peaks) in [
            ("cpu", rankings.cpu),
            ("memory", rankings.memory),
            ("disk_read", rankings.disk_read),
            ("disk_write", rankings.disk_write),
            ("receive", rankings.receive),
            ("transmit", rankings.transmit),
        ] {
            if let Some(peaks) = peaks {
                rows.insert(
                    key.into(),
                    json!(crate::charts::process_chart_rows(
                        peaks,
                        at - 999,
                        at + 1_000
                    )),
                );
            }
        }
        if !rows.is_empty() {
            data["process_rankings"] = Value::Object(rows);
        }
    }
    data
}

fn gpu(value: wire::GpuMetrics) -> Option<Value> {
    if value.id.is_empty()
        || value.id.len() > 128
        || value.name.is_empty()
        || value.name.len() > 192
    {
        return None;
    }
    let utilization = value
        .utilization_percent
        .filter(|v| (0.0..=100.0).contains(v));
    let memory = value
        .memory
        .filter(|v| v.capacity_bytes > 0 && v.used_bytes <= v.capacity_bytes);
    let temperature = value.temperature_celsius.filter(|v| v.is_finite());
    let power = value.power_watts.filter(|v| v.is_finite() && *v >= 0.0);
    let supported = [
        (
            wire::GpuMetric::Utilization,
            "utilization",
            utilization.is_some(),
        ),
        (wire::GpuMetric::Memory, "memory", memory.is_some()),
        (
            wire::GpuMetric::Temperature,
            "temperature",
            temperature.is_some(),
        ),
        (wire::GpuMetric::Power, "power", power.is_some()),
    ]
    .into_iter()
    .filter_map(|(metric, name, has_reading)| {
        (has_reading || value.supported.contains(&(metric as i32))).then_some(name)
    })
    .collect::<Vec<_>>();
    if supported.is_empty() {
        return None;
    }
    Some(json!({
        "id":value.id, "name":value.name, "supported":supported,
        "utilization_percent":utilization, "memory":self::memory(memory),
        "temperature_celsius":temperature, "power_watts":power
    }))
}

pub fn inventory(value: wire::InventorySnapshot) -> Value {
    json!({
        "observed_at":when(value.observed_at),
        "docker_host":value.docker_host.map(|host| json!({
            "name":host.name,"os":host.operating_system,"engine":host.engine_version,"cpus":host.logical_cpus
        })),
        "resources": value.resources.map(|resources| json!({
            "volumes": resource_list(resources.volumes),
            "images": resource_list(resources.images),
            "networks": resource_list(resources.networks),
            "images_usage": usage(resources.images_usage), "volumes_usage": usage(resources.volumes_usage)
        })),
        "containers":value.containers.into_iter().map(|item| json!({
            "id":item.docker_id,"name":item.name,"image":item.image_reference,"image_id":item.image_id,
            "nodeye_agent":item.nodeye_agent || crate::docker::is_agent_image(&item.image_reference),
            "state":wire::ContainerState::try_from(item.state).unwrap_or_default().as_str_name().trim_start_matches("CONTAINER_STATE_").to_ascii_lowercase(),
            "health":wire::ContainerHealth::try_from(item.health).unwrap_or_default().as_str_name().trim_start_matches("CONTAINER_HEALTH_").to_ascii_lowercase(),
            "started_at":when(item.started_at),"exit_code":item.exit_code,"restart_count":item.restart_count,
            "addresses":item.addresses.into_iter().filter_map(|address| {
                let ip = address.ip.parse::<std::net::IpAddr>().ok()?;
                (!ip.is_unspecified()).then(|| json!({"network":address.network,"ip":ip.to_string()}))
            }).collect::<Vec<_>>(),
            "ports":item.ports.into_iter().filter_map(|port| {
                let ip = port.ip.parse::<std::net::IpAddr>().ok()?;
                (port.port > 0 && port.port <= u16::MAX as u32 && matches!(port.protocol.as_str(), "" | "tcp" | "udp" | "sctp"))
                    .then(|| json!({"ip":ip.to_string(),"port":port.port,"protocol":port.protocol}))
            }).collect::<Vec<_>>()
        })).collect::<Vec<_>>()
    })
}

fn usage(value: Option<wire::DockerUsage>) -> Option<Value> {
    value.map(|usage| {
        json!({
            "unused":usage.unused,
            "reclaimable_bytes":usage.reclaimable_bytes,
            "reclaimable_max_bytes":usage.reclaimable_max_bytes,
        })
    })
}

fn resource_list(value: Option<wire::DockerResourceList>) -> Option<Value> {
    value.map(|list| {
        json!({
            "limited": list.limited || list.items.len() > 250,
            "items": list.items.into_iter().take(250).map(|item| json!({
                "id":item.id,"name":item.name,"driver":item.driver,"scope":item.scope,
                "size":item.size_bytes,"unused":item.unused,"containers":item.containers,
                "mountpoint":(!item.mountpoint.is_empty()).then_some(item.mountpoint),
                "pools":item.pools.into_iter().map(|pool| json!({
                    "subnet":(!pool.subnet.is_empty()).then_some(pool.subnet),
                    "gateway":(!pool.gateway.is_empty()).then_some(pool.gateway)
                })).collect::<Vec<_>>()
            })).collect::<Vec<_>>()
        })
    })
}

fn disk_rates(value: Option<wire::DiskRates>) -> Option<Value> {
    value.map(|disk| {
        json!({
            "read_rate":disk.read_bytes_per_second,
            "write_rate":disk.write_bytes_per_second
        })
    })
}

fn memory(value: Option<wire::MemoryMetrics>) -> Option<Value> {
    value.map(|memory| json!({"used":memory.used_bytes,"capacity":memory.capacity_bytes}))
}

fn network(value: Option<wire::NetworkMetrics>) -> Option<Vec<Value>> {
    value.map(|network| network.interfaces.into_iter().map(|interface| json!({
        "name":interface.name,"received":interface.received_bytes,"transmitted":interface.transmitted_bytes,
        "receive_rate":interface.receive_bytes_per_second,"transmit_rate":interface.transmit_bytes_per_second,
        "link_speed":interface.link_bits_per_second
    })).collect())
}

pub fn when(value: Option<Timestamp>) -> Option<DateTime<Utc>> {
    let value = value?;
    DateTime::from_timestamp(value.seconds, u32::try_from(value.nanos).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwards_reported_docker_addresses_and_allows_missing_fields() {
        let view = inventory(wire::InventorySnapshot {
            containers: vec![
                wire::ContainerRecord {
                    addresses: vec![wire::ContainerAddress {
                        network: "bridge".into(),
                        ip: "fd00::2".into(),
                    }],
                    ..Default::default()
                },
                wire::ContainerRecord::default(),
            ],
            resources: Some(wire::DockerResources {
                networks: Some(wire::DockerResourceList {
                    items: vec![wire::DockerResource {
                        pools: vec![wire::DockerNetworkPool {
                            subnet: "fd00::/64".into(),
                            gateway: "fd00::1".into(),
                        }],
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(
            view["containers"][0]["addresses"],
            json!([{"network":"bridge","ip":"fd00::2"}])
        );
        assert_eq!(view["containers"][1]["addresses"], json!([]));
        assert_eq!(
            view["resources"]["networks"]["items"][0]["pools"],
            json!([{"subnet":"fd00::/64","gateway":"fd00::1"}])
        );
    }
}
