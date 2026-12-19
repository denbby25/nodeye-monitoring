//! Informational Docker alerts shared by Cloud and self-hosted installations.

use std::collections::HashSet;

use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use crate::{
    alerts::{Category, Details, State},
    gateway::Gateway,
    image_checks::{Candidate, ImageStatus},
};

pub const PRUNE_REMINDER_TIME: &str = "08:00";
const MIN_UNUSED_IMAGES: u64 = 5;

#[derive(Serialize)]
pub struct UpdateNotice {
    pub agent_id: Uuid,
    pub container: String,
    pub digest: String,
}

impl UpdateNotice {
    pub fn from_scan(gateway: &Gateway, candidate: Candidate, status: ImageStatus) -> Option<Self> {
        let digest = status.registry_digest.filter(|digest| {
            status.available
                && digest.strip_prefix("sha256:").is_some_and(|hash| {
                    hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
        })?;
        let inventory = gateway.inventory(candidate.agent)?;
        let item = candidate.matching_container(&inventory)?;
        // The Docker name survives recreation, while the runtime ID changes.
        let container = item["name"]
            .as_str()
            .map(|name| name.trim_start_matches('/'))
            .filter(|name| !name.is_empty() && name.len() <= 256)
            .unwrap_or(&candidate.docker_id)
            .to_owned();
        Some(Self {
            agent_id: candidate.agent,
            container,
            digest: digest.to_ascii_lowercase(),
        })
    }
}

/// Checked updates are in detection order. The database can return fresh claims in any order.
pub fn update_alert(
    checked: &[UpdateNotice],
    fresh: &[(Uuid, String, String)],
) -> Option<(Details<'static>, String)> {
    let claims: HashSet<_> = fresh
        .iter()
        .map(|(agent, container, digest)| (*agent, container.as_str(), digest.as_str()))
        .collect();
    let latest = checked.iter().rev().find(|notice| {
        claims.contains(&(
            notice.agent_id,
            notice.container.as_str(),
            notice.digest.as_str(),
        ))
    })?;
    let agent = latest.agent_id;
    let target = fresh.iter().all(|(id, _, _)| *id == agent).then_some(agent);
    let container = &latest.container;
    let message = match fresh.len() - 1 {
        0 => format!("{container} has an update"),
        1 => format!("{container} and 1 other container have updates"),
        others => format!("{container} and {others} other containers have updates"),
    };
    Some((
        Details {
            kind: Category::ContainerUpdate,
            state: State::Info,
            target_id: target,
            monitor_kind: None,
        },
        message,
    ))
}

pub fn auto_update_alert(agent: Uuid, names: &[String]) -> Option<(Details<'static>, String)> {
    let (first, rest) = names.split_first()?;
    let message = match rest.len() {
        0 => format!("{first} was auto updated"),
        1 => format!("{first} and 1 other was auto updated"),
        others => format!("{first} and {others} others were auto updated"),
    };
    Some((
        Details {
            kind: Category::ContainerAutoUpdate,
            state: State::Info,
            target_id: Some(agent),
            monitor_kind: None,
        },
        message,
    ))
}

#[derive(Serialize)]
pub struct PruneReminder {
    pub agent_id: Uuid,
    pub unused: u64,
}

pub fn prune_reminders(gateway: &Gateway) -> Vec<PruneReminder> {
    gateway
        .inventories()
        .into_iter()
        .filter_map(|(agent_id, inventory)| {
            let unused = unused_images(&inventory.data["resources"]);
            (unused >= MIN_UNUSED_IMAGES).then_some(PruneReminder { agent_id, unused })
        })
        .collect()
}

fn unused_images(resources: &Value) -> u64 {
    resources["images_usage"]["unused"]
        .as_u64()
        .unwrap_or_else(|| {
            // Inventory lists may contain several tags for one image ID.
            resources["images"]["items"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|item| item["unused"] == true)
                .filter_map(|item| item["id"].as_str().filter(|id| !id.is_empty()))
                .collect::<HashSet<_>>()
                .len() as u64
        })
}

pub fn prune_alert(agent: Uuid, name: &str, unused: u64) -> (Details<'static>, String) {
    (
        Details {
            kind: Category::ContainerPruneReminder,
            state: State::Info,
            target_id: Some(agent),
            monitor_kind: None,
        },
        format!("{unused} unused Docker images can be pruned on {name}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn update_alert_names_the_latest_fresh_container() {
        let agent = Uuid::new_v4();
        let checked =
            ["redis", "postgres", "Portainer", "already-notified"].map(|container| UpdateNotice {
                agent_id: agent,
                container: container.into(),
                digest: "v1".into(),
            });
        let fresh = ["Portainer", "redis", "postgres"]
            .map(|container| (agent, container.into(), "v1".into()));
        assert_eq!(
            update_alert(&checked, &fresh).unwrap().1,
            "Portainer and 2 other containers have updates"
        );
        assert_eq!(
            update_alert(&checked, &fresh[..1]).unwrap().1,
            "Portainer has an update"
        );
        assert!(update_alert(&checked, &[]).is_none());
    }

    #[test]
    fn unused_images_use_the_summary_or_count_distinct_unused_ids() {
        let mut resources = json!({
            "images": {"items": [
                {"id":"old","name":"old:latest","unused":true},
                {"id":"old","name":"old:v1","unused":true},
                {"id":"another","unused":true},
                {"id":"used","unused":false},
                {"id":"unknown"}
            ]}
        });
        assert_eq!(unused_images(&resources), 2);
        resources["images_usage"] = json!({"unused": 7});
        assert_eq!(unused_images(&resources), 7);
        resources["images_usage"] = json!({"unused": 0});
        assert_eq!(unused_images(&resources), 0);
    }
}
