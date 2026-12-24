//! Shared Docker monitoring and command rules.

use std::{num::NonZeroU32, ops::Range};

use chrono::{DateTime, NaiveTime, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    operation_stream,
    protocol::{self as wire, ContainerAction, DockerPrune, DockerPruneResult},
};

pub const MAX_PROCESS_SEARCH_BYTES: usize = 2048;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Inventory {
    Containers,
    Volumes,
    Images,
    Networks,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryPage {
    page: NonZeroU32,
    #[serde(default)]
    refresh: bool,
}

impl InventoryPage {
    pub fn rows(self, total: usize) -> (Range<usize>, u32, bool) {
        const SIZE: usize = 25;
        let last = total.div_ceil(SIZE).max(1);
        let page = (self.page.get() as usize).min(last);
        let first = if self.refresh { 0 } else { (page - 1) * SIZE };
        (first..(page * SIZE).min(total), page as u32, page < last)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Start,
    Stop,
    Restart,
    Recreate,
    RecreateLocal,
    Remove,
    #[serde(skip)]
    PullImage(String),
}

impl Action {
    pub fn names(&self) -> (&'static str, ContainerAction) {
        match self {
            Self::Start => ("start", ContainerAction::Start),
            Self::Stop => ("stop", ContainerAction::Stop),
            Self::Restart => ("restart", ContainerAction::Restart),
            Self::Recreate => ("recreate", ContainerAction::PullAndRecreateRunning),
            Self::RecreateLocal => ("recreate", ContainerAction::RecreateLocal),
            Self::PullImage(_) => ("pull_image", ContainerAction::PullImage),
            Self::Remove => ("remove", ContainerAction::Remove),
        }
    }
}

pub fn exact_docker_id(container: &str) -> bool {
    container.len() == 64 && container.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub fn is_agent_image(reference: &str) -> bool {
    let repository = reference.split('@').next().unwrap_or_default();
    repository
        .rsplit_once(':')
        .map_or(repository, |(name, _)| name)
        == "ghcr.io/denbby25/nodeye-agent"
}

pub fn protects_agent(action: ContainerAction, inventory: &Value, target: &str) -> bool {
    matches!(action, ContainerAction::Stop | ContainerAction::Remove)
        && inventory["containers"].as_array().is_some_and(|items| {
            items.iter().any(|item| {
                item["id"] == target
                    && (item["nodeye_agent"] == true
                        || item["image"].as_str().is_some_and(is_agent_image))
            })
        })
}

pub fn outcome_state(outcome: i32) -> &'static str {
    match wire::OperationOutcome::try_from(outcome).unwrap_or_default() {
        wire::OperationOutcome::Succeeded => "succeeded",
        wire::OperationOutcome::Rejected => "rejected",
        wire::OperationOutcome::Failed => "failed",
        _ => "unknown",
    }
}

pub fn stream_event(
    event: &wire::container_operation_event::Event,
) -> Option<operation_stream::Event> {
    use wire::container_operation_event::Event;
    Some(match event {
        Event::Output(chunk) => {
            let bytes = &chunk.data[..chunk.data.len().min(4096)];
            operation_stream::Event::Output(String::from_utf8_lossy(bytes).into_owned())
        }
        Event::Progress(progress) => operation_stream::Event::Progress(progress.message.clone()),
        Event::Result(result) => operation_stream::Event::End {
            state: outcome_state(result.outcome).into(),
            message: result.error.as_ref().map(|error| error.message.clone()),
        },
    })
}

pub fn reference_key(reference: &str) -> String {
    let (registry, path) = match reference.split_once('/') {
        Some(("index.docker.io", path)) => ("docker.io", path),
        Some((registry, path)) if registry.contains(['.', ':']) || registry == "localhost" => {
            (registry, path)
        }
        _ => ("docker.io", reference),
    };
    let mut key = if registry == "docker.io" && !path.contains('/') {
        format!("{registry}/library/{path}")
    } else {
        format!("{registry}/{path}")
    };
    if !path
        .rsplit('/')
        .next()
        .is_some_and(|name| name.contains(':'))
    {
        key.push_str(":latest");
    }
    key
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutoUpdates {
    pub enabled: bool,
    pub scheduled_at: String,
    pub containers: Option<Vec<String>>,
}

impl AutoUpdates {
    pub fn normalize(&mut self) -> Option<()> {
        let time = NaiveTime::parse_from_str(&self.scheduled_at, "%H:%M").ok()?;
        if time.format("%H:%M").to_string() != self.scheduled_at
            || self.containers.as_ref().is_some_and(|names| {
                names.len() > 500
                    || (self.enabled && names.is_empty())
                    || names.iter().any(|name| {
                        name.is_empty()
                            || name.len() > 255
                            || !name
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                    })
            })
        {
            return None;
        }
        if let Some(names) = &mut self.containers {
            names.sort_unstable();
            names.dedup();
        }
        Some(())
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PruneOptions {
    containers: bool,
    images: bool,
    all_unused_images: bool,
    networks: bool,
    volumes: bool,
    build_cache: bool,
}

impl PruneOptions {
    pub fn request(self, id: Uuid) -> Option<DockerPrune> {
        if !((self.containers || self.images || self.networks || self.volumes || self.build_cache)
            && (self.images || !self.all_unused_images))
        {
            return None;
        }
        Some(DockerPrune {
            request_id: id.to_string(),
            containers: self.containers,
            images: self.images,
            all_unused_images: self.all_unused_images,
            networks: self.networks,
            volumes: self.volumes,
            build_cache: self.build_cache,
            history_keep_days: None,
            clear_agent_data: false,
        })
    }
}

pub const HISTORY_KEEP_DAYS: [u32; 3] = [1, 7, 14];

pub fn prune_response(result: DockerPruneResult) -> Value {
    if let Some(rows) = result.history_rows_removed {
        return json!({"removed_rows": rows, "complete": result.rejection.is_empty()});
    }
    json!({
        "rejection": (!result.rejection.is_empty()).then_some(result.rejection),
        "steps": result.steps.into_iter().take(5).map(|step| json!({
            "resource":step.resource,"completed":step.completed,"removed":step.removed,
            "reclaimed_bytes":step.reclaimed_bytes,"storage_reduction_bytes":step.storage_reduction_bytes
        })).collect::<Vec<_>>()
    })
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessSort {
    Cpu,
    Memory,
    Name,
}

pub fn process_page(page: wire::HostProcessPage, name_sort_available: bool) -> Value {
    let processes: Vec<_> = page
        .processes
        .into_iter()
        .take(10)
        .map(|process| {
            json!({
                "pid": process.pid,
                "name": process.name.chars().take(128).collect::<String>(),
                "cpu_percent": process.cpu_percent,
                "memory_bytes": process.memory_bytes,
                "uptime_seconds": process.uptime_seconds,
                "command_line": process.command_line.map(|line| line.chars().take(2049).collect::<String>()),
            })
        })
        .collect();
    json!({
        "page": page.page,
        "page_count": page.page_count,
        "name_sort_available": name_sort_available,
        "processes": processes,
    })
}

pub fn prune_removed_resources(result: &DockerPruneResult) -> bool {
    match result.history_rows_removed {
        Some(rows) => rows > 0,
        None => result
            .steps
            .iter()
            .any(|step| step.completed && step.removed),
    }
}

pub fn operation_description(action: &str) -> &'static str {
    match action {
        "start" => "Started container",
        "stop" => "Stopped container",
        "restart" => "Restarted container",
        "remove" => "Removed container",
        "pull_image" => "Pulled Docker image",
        _ => "Recreated container",
    }
}

pub fn checkable_reference(reference: &str) -> bool {
    !reference.contains('@') && !reference.starts_with("sha256:")
}

pub fn schedule_slot(now: DateTime<Utc>, zone: Tz) -> (String, String) {
    let local = now.with_timezone(&zone);
    (
        local.format("%F").to_string(),
        local.format("%H:%M").to_string(),
    )
}

pub fn scheduled_containers<'a>(inventory: &'a Value, config: &AutoUpdates) -> Vec<&'a Value> {
    let mut items: Vec<_> = inventory["containers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| {
            matches!(
                item["state"].as_str(),
                Some("running" | "created" | "exited")
            ) && config.containers.as_ref().is_none_or(|names| {
                item["name"]
                    .as_str()
                    .is_some_and(|name| names.iter().any(|value| value == name))
            })
        })
        .collect();
    items.sort_unstable_by(|a, b| {
        (a["name"].as_str(), a["id"].as_str()).cmp(&(b["name"].as_str(), b["id"].as_str()))
    });
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_events_map_to_stream_output() {
        use wire::container_operation_event::Event;
        let event = Event::Output(wire::ConsoleChunk {
            channel: 0,
            data: b"line\n".to_vec(),
        });
        assert_eq!(
            stream_event(&event),
            Some(operation_stream::Event::Output("line\n".into()))
        );
        let result = Event::Result(wire::OperationResult {
            outcome: wire::OperationOutcome::Succeeded as i32,
            ..Default::default()
        });
        assert_eq!(
            stream_event(&result),
            Some(operation_stream::Event::End {
                state: "succeeded".into(),
                message: None,
            })
        );
    }
    #[test]
    fn same_tag_aliases_share_the_rate_limit() {
        let name = reference_key("redis");
        assert_eq!(name, reference_key("index.docker.io/redis:latest"));
        assert_eq!(name, reference_key("docker.io/library/redis"));
        assert_ne!(name, reference_key("redis:stable"));
        assert_eq!(
            reference_key("localhost:5000/redis"),
            "localhost:5000/redis:latest"
        );
    }

    #[test]
    fn protects_current_and_legacy_agents_while_allowing_recreate() {
        let inventory = json!({"containers": [
            {"id": "custom-agent", "nodeye_agent": true, "image": "local:agent"},
            {"id": "legacy-agent", "image": "ghcr.io/denbby25/nodeye-agent:latest"},
            {"id": "other", "image": "ghcr.io/denbby25/nodeye-agent-demo:latest"},
        ]});
        for id in ["custom-agent", "legacy-agent"] {
            assert!(protects_agent(ContainerAction::Stop, &inventory, id));
            assert!(protects_agent(ContainerAction::Remove, &inventory, id));
            assert!(!protects_agent(
                ContainerAction::PullAndRecreateRunning,
                &inventory,
                id
            ));
        }
        assert!(!protects_agent(
            ContainerAction::Remove,
            &inventory,
            "other"
        ));
    }
}
