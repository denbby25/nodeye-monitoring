use serde_json::{Value, json};
use tokio::sync::oneshot;
use uuid::Uuid;

use super::{Gateway, Problem, ServerPayload, wire};
use crate::vulnerabilities::{CHUNK_BYTES, MAX_REPORT, Report, SCAN_TIMEOUT};
use wire::vulnerability_progress::Phase;

pub(super) struct PendingScan {
    id: Uuid,
    data: Vec<u8>,
    progress: Option<wire::VulnerabilityProgress>,
    sender: oneshot::Sender<Vec<u8>>,
}

struct Scan<'a> {
    gateway: &'a Gateway,
    agent: Uuid,
    id: Uuid,
}

impl Drop for Scan<'_> {
    fn drop(&mut self) {
        let mut scans = self
            .gateway
            .vulnerability_scans
            .lock()
            .expect("pending scans");
        if scans
            .get(&self.agent)
            .is_some_and(|scan| scan.id == self.id)
        {
            scans.remove(&self.agent);
        }
    }
}

impl Gateway {
    pub fn can_scan_vulnerabilities(&self, agent: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .is_some_and(|link| link.vulnerability_scan)
    }

    pub fn set_vulnerability_monitoring(&self, agent: Uuid, enabled: bool) -> Result<(), Problem> {
        self.send(
            agent,
            ServerPayload::VulnerabilityMonitoring(wire::VulnerabilityMonitoring { enabled }),
        )
    }

    /// Latest live progress for this agent's outstanding request, if reported.
    pub fn vulnerability_progress(&self, agent: Uuid) -> Option<Value> {
        let scans = self.vulnerability_scans.lock().expect("pending scans");
        let progress = scans.get(&agent)?.progress.as_ref()?;
        let phase = match progress.phase() {
            Phase::Databases => "databases",
            Phase::HostPackages => "host_packages",
            Phase::DockerImages => "docker_images",
            Phase::Report => "report",
            Phase::Unspecified => return None,
        };
        Some(json!({"phase": phase, "image": progress.image, "images": progress.images}))
    }

    pub async fn scan_vulnerabilities(&self, agent: Uuid) -> Option<Report> {
        if !self.can_scan_vulnerabilities(agent) {
            return None;
        }
        let id = Uuid::new_v4();
        let (sender, receiver) = oneshot::channel();
        {
            let mut scans = self.vulnerability_scans.lock().expect("pending scans");
            if scans.contains_key(&agent) {
                return None;
            }
            scans.insert(
                agent,
                PendingScan {
                    id,
                    data: Vec::new(),
                    progress: None,
                    sender,
                },
            );
        }
        let _scan = Scan {
            gateway: self,
            agent,
            id,
        };
        self.send(
            agent,
            ServerPayload::ScanVulnerabilities(wire::ScanVulnerabilities {
                request_id: id.to_string(),
            }),
        )
        .ok()?;
        let report = tokio::time::timeout(SCAN_TIMEOUT, receiver)
            .await
            .ok()?
            .ok()?;
        serde_json::from_slice(&report).ok()
    }

    pub fn cancel_vulnerability_scan(&self, agent: Uuid) {
        let scan = self
            .vulnerability_scans
            .lock()
            .expect("pending scans")
            .remove(&agent);
        if let Some(scan) = scan {
            let _ = self.send(
                agent,
                ServerPayload::CancelVulnerabilityScan(wire::ScanVulnerabilities {
                    request_id: scan.id.to_string(),
                }),
            );
        }
    }

    pub fn accept_vulnerability_chunk(&self, agent: Uuid, chunk: wire::VulnerabilityChunk) {
        let Ok(id) = Uuid::parse_str(&chunk.request_id) else {
            return;
        };
        let mut scans = self.vulnerability_scans.lock().expect("pending scans");
        let Some(scan) = scans.get_mut(&agent).filter(|scan| scan.id == id) else {
            return;
        };
        if !chunk.done && chunk.data.is_empty() {
            if let Some(progress) = chunk.progress {
                scan.progress = Some(progress);
            }
            return;
        }
        if chunk.data.len() > CHUNK_BYTES || scan.data.len() + chunk.data.len() > MAX_REPORT {
            scans.remove(&agent);
            return;
        }
        scan.data.extend(chunk.data);
        if chunk.done {
            let scan = scans.remove(&agent).expect("correlated scan exists");
            let _ = scan.sender.send(scan.data);
        }
    }
}

pub const CHECKS_DISABLED: Problem = Problem(
    http::StatusCode::CONFLICT,
    "vulnerability_checks_disabled",
    "Enable vulnerability checks before scanning.",
);
