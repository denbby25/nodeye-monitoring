use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::{Gateway, Problem, ServerPayload, wire};
use crate::vulnerabilities::{
    CHUNK_BYTES, LEGACY_MAX_REPORT, ReportBatch, SCAN_TIMEOUT, ScanResult,
};
use wire::vulnerability_progress::Phase;

pub(super) struct PendingScan {
    id: Uuid,
    progress: Option<wire::VulnerabilityProgress>,
    sender: mpsc::Sender<wire::VulnerabilityChunk>,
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

    pub fn can_scan_container_vulnerabilities(&self, agent: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .is_some_and(|link| link.vulnerability_scan && link.targeted_vulnerability_scan)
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

    pub async fn scan_vulnerabilities<E: Send, F: Future<Output = Result<(), E>> + Send>(
        &self,
        agent: Uuid,
        id: Uuid,
        container: Option<&str>,
        mut store: impl FnMut(ReportBatch) -> F + Send,
    ) -> Result<Option<ScanResult>, E> {
        if !self.can_scan_vulnerabilities(agent)
            || (container.is_some() && !self.can_scan_container_vulnerabilities(agent))
        {
            return Ok(None);
        }
        let (sender, mut receiver) = mpsc::channel(4);
        {
            let mut scans = self.vulnerability_scans.lock().expect("pending scans");
            if scans.contains_key(&agent) {
                return Ok(None);
            }
            scans.insert(
                agent,
                PendingScan {
                    id,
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
        if self
            .send(
                agent,
                ServerPayload::ScanVulnerabilities(wire::ScanVulnerabilities {
                    request_id: id.to_string(),
                    batched_report: true,
                    container_id: container.unwrap_or_default().to_owned(),
                }),
            )
            .is_err()
        {
            return Ok(None);
        }
        let result = tokio::time::timeout(SCAN_TIMEOUT, async {
            let mut legacy = Vec::new();
            let mut mode = None;
            while let Some(chunk) = receiver.recv().await {
                if chunk.data.len() > CHUNK_BYTES
                    || mode.is_some_and(|batched| batched != chunk.batched_report)
                {
                    break;
                }
                mode = Some(chunk.batched_report);
                if chunk.batched_report {
                    match serde_json::from_slice(&chunk.data) {
                        Ok(ReportBatch::Complete(status)) if chunk.done => {
                            return Ok(Some(ScanResult::Batched(status)));
                        }
                        Ok(ReportBatch::Complete(_)) | Err(_) => break,
                        Ok(batch) if !chunk.done => store(batch).await?,
                        Ok(_) => break,
                    }
                } else {
                    if container.is_some() || legacy.len() + chunk.data.len() > LEGACY_MAX_REPORT {
                        break;
                    }
                    legacy.extend(chunk.data);
                    if chunk.done {
                        return Ok(serde_json::from_slice(&legacy).ok().map(ScanResult::Legacy));
                    }
                }
            }
            Ok(None)
        })
        .await
        .unwrap_or(Ok(None));
        if !matches!(&result, Ok(Some(_))) {
            self.cancel_scan(agent, Some(id));
        }
        result
    }

    pub fn cancel_vulnerability_scan(&self, agent: Uuid) {
        self.cancel_scan(agent, None);
    }

    fn cancel_scan(&self, agent: Uuid, id: Option<Uuid>) {
        let scan = {
            let mut scans = self.vulnerability_scans.lock().expect("pending scans");
            if id.is_some_and(|id| scans.get(&agent).is_none_or(|scan| scan.id != id)) {
                return;
            }
            scans.remove(&agent)
        };
        if let Some(scan) = scan {
            let _ = self.send(
                agent,
                ServerPayload::CancelVulnerabilityScan(wire::ScanVulnerabilities {
                    request_id: scan.id.to_string(),
                    ..Default::default()
                }),
            );
        }
    }

    pub async fn accept_vulnerability_chunk(&self, agent: Uuid, chunk: wire::VulnerabilityChunk) {
        let Ok(id) = Uuid::parse_str(&chunk.request_id) else {
            return;
        };
        let sender = {
            let mut scans = self.vulnerability_scans.lock().expect("pending scans");
            let Some(scan) = scans.get_mut(&agent).filter(|scan| scan.id == id) else {
                return;
            };
            if !chunk.done && chunk.data.is_empty() && !chunk.batched_report {
                if let Some(progress) = chunk.progress {
                    scan.progress = Some(progress);
                }
                return;
            }
            scan.sender.clone()
        };
        let _ = sender.send(chunk).await;
    }
}

pub const CHECKS_DISABLED: Problem = Problem(
    http::StatusCode::CONFLICT,
    "vulnerability_checks_disabled",
    "Enable vulnerability checks before scanning.",
);
