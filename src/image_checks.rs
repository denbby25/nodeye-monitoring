//! Scheduling limits and freshness checks for Docker image probes.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use serde_json::Value;
use tokio::{
    sync::{Mutex, OwnedMutexGuard, Semaphore, SemaphorePermit},
    time::{self, Instant},
};
use uuid::Uuid;

use crate::{
    docker::{checkable_reference, reference_key},
    gateway::{Gateway, LiveInventory},
};

pub const CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);
pub const RESULT_TTL_SECONDS: i64 = CHECK_INTERVAL.as_secs() as i64 + 10 * 60;
const REQUEST_SPACING: Duration = Duration::from_millis(500);
pub const MAX_CHECKS: usize = 8;

pub struct Checks {
    references: Mutex<HashMap<String, Arc<Mutex<Instant>>>>,
    slots: Semaphore,
}

pub struct Candidate {
    pub agent: Uuid,
    pub docker_id: String,
    pub reference: String,
}

impl Candidate {
    pub fn from_container(agent: Uuid, item: &Value) -> Option<Self> {
        let reference = item["image"].as_str()?;
        if reference.is_empty() || (reference.len() > 512 && reference.chars().count() > 512) {
            return None;
        }
        Some(Self {
            agent,
            docker_id: item["id"].as_str()?.to_owned(),
            reference: reference.to_owned(),
        })
    }
}

impl Default for Checks {
    fn default() -> Self {
        Self {
            references: Mutex::default(),
            slots: Semaphore::new(MAX_CHECKS),
        }
    }
}

pub struct CheckedImage<'a> {
    pub status: ImageStatus,
    _reference: OwnedMutexGuard<Instant>,
    _permit: SemaphorePermit<'a>,
}

pub struct ImageStatus {
    pub available: bool,
    pub registry_digest: Option<String>,
}

impl Checks {
    pub async fn available(
        &self,
        gateway: &Gateway,
        candidate: &Candidate,
        credential: Option<crate::protocol::RegistryCredential>,
    ) -> Option<CheckedImage<'_>> {
        let agent = candidate.agent;
        if !gateway.can_check_images(agent) || !checkable_reference(&candidate.reference) {
            return None;
        }
        let reference = {
            let mut references = self.references.lock().await;
            let now = Instant::now();
            references.retain(|_, next| {
                Arc::strong_count(next) > 1 || next.try_lock().is_ok_and(|next| *next > now)
            });
            references
                .entry(reference_key(&candidate.reference))
                .or_insert_with(|| Arc::new(Mutex::new(now)))
                .clone()
        };
        // Keep the same tag serialized across agents. Cooldown starts after the reply so
        // local image inspection latency cannot bunch registry requests together.
        let mut next = reference.lock_owned().await;
        time::sleep_until(*next).await;
        let permit = self.slots.acquire().await.expect("image check slots");
        let checked = gateway
            .check_image(agent, &candidate.docker_id, credential)
            .await;
        *next = Instant::now() + REQUEST_SPACING;
        let result = checked.filter(|result| {
            result.image_reference == candidate.reference
                || reference_key(&result.image_reference) == reference_key(&candidate.reference)
        })?;
        // Keep successive checks ordered until the adapter finishes persisting the result.
        Some(CheckedImage {
            status: ImageStatus {
                available: result.update_available?,
                registry_digest: result.registry_digest,
            },
            _reference: next,
            _permit: permit,
        })
    }
}

pub fn scan_candidates(
    inventories: &[(Uuid, Arc<LiveInventory>)],
    online: &HashSet<Uuid>,
) -> Vec<Candidate> {
    let mut candidates: Vec<_> = inventories
        .iter()
        .filter(|(id, _)| online.contains(id))
        .flat_map(|(id, inventory)| {
            inventory.data["containers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|item| Candidate::from_container(*id, item))
        })
        .collect();
    candidates.sort_unstable_by(|left, right| {
        (left.agent, &left.docker_id).cmp(&(right.agent, &right.docker_id))
    });
    candidates
        .dedup_by(|left, right| left.agent == right.agent && left.docker_id == right.docker_id);
    candidates
}

impl Candidate {
    pub(crate) fn matching_container<'a>(&self, inventory: &'a LiveInventory) -> Option<&'a Value> {
        inventory.data["containers"]
            .as_array()?
            .iter()
            .find(|item| item["id"] == self.docker_id && item["image"] == self.reference)
    }

    pub fn in_inventory(&self, inventory: &LiveInventory) -> bool {
        self.matching_container(inventory).is_some()
    }
}
