//! Vulnerability report contract and mobile projections.

use std::{collections::HashSet, time::Duration};

use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const MAX_REPORT: usize = 8 * 1024 * 1024;
pub const CHUNK_BYTES: usize = 128 * 1024;
pub const SCAN_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// A completed regular scan is due again at the next local midnight.
pub const DAILY_SCAN: i64 = -1;
pub const RETRY_INTERVAL: i64 = 30 * 60;
pub const SCAN_LEASE: i64 = 16 * 60;
const PAGE_SIZE: usize = 30;

/// Start of the current day in the configured time zone, as a UTC instant.
/// A skipped midnight moves to the first valid instant of the day.
pub fn local_midnight(now: DateTime<Utc>, zone: &str) -> i64 {
    let zone = zone.parse().unwrap_or(Tz::UTC);
    let midnight = now.with_timezone(&zone).date_naive().and_hms_opt(0, 0, 0);
    midnight
        .and_then(|local| {
            crate::time_zone::local_instants(local, zone)
                .earliest()
                .or_else(|| crate::time_zone::retention_instant(local, zone))
        })
        .unwrap_or(now)
        .timestamp()
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    All,
    Docker,
    Host,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Unknown,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub severity: Severity,
    pub id: String,
    pub package: String,
    pub installed: String,
    pub fixed: String,
}

#[derive(Deserialize, Serialize)]
pub struct Target {
    pub key: String,
    pub name: String,
    pub version: String,
    pub container: Option<String>,
    pub error: Option<String>,
    pub findings: Vec<Finding>,
}

impl Target {
    fn summary(&self, scope: Scope) -> Value {
        let critical = self
            .findings
            .iter()
            .filter(|finding| finding.severity == Severity::Critical)
            .count();
        json!({"key": self.key, "name": self.name, "version": self.version, "scope": scope,
            "container": self.container, "error": self.error,
            "findings": self.findings.len(), "critical": critical})
    }
}

#[derive(Default, Deserialize, Serialize)]
pub struct Section {
    pub error: Option<String>,
    pub targets: Vec<Target>,
}

#[derive(Default, Deserialize, Serialize)]
pub struct Report {
    pub error: Option<String>,
    pub docker: Section,
    pub host: Section,
}

impl Report {
    pub fn partial(&self) -> bool {
        self.docker.error.is_some()
            || self.host.error.is_some()
            || self
                .docker
                .targets
                .iter()
                .any(|target| target.error.is_some())
    }

    pub fn critical(&self) -> impl Iterator<Item = (String, &Target, &str)> {
        let mut seen = HashSet::new();
        [
            ("docker", &self.docker.targets),
            ("host", &self.host.targets),
        ]
        .into_iter()
        .flat_map(|(scope, targets)| targets.iter().map(move |target| (scope, target)))
        .flat_map(|(scope, target)| {
            target.findings.iter().filter_map(move |finding| {
                (finding.severity == Severity::Critical).then_some((
                    scope,
                    target,
                    finding.id.as_str(),
                ))
            })
        })
        .filter(move |&(scope, target, id)| seen.insert((scope, target.key.as_str(), id)))
        .map(|(scope, target, id)| (format!("{scope}:{}", target.key), target, id))
    }

    pub fn page(&self, scope: Scope, page: u32, key: Option<&str>, search: Option<&str>) -> Value {
        let sections: &[(Scope, &Section)] = match scope {
            Scope::All => &[(Scope::Docker, &self.docker), (Scope::Host, &self.host)],
            Scope::Docker => &[(Scope::Docker, &self.docker)],
            Scope::Host => &[(Scope::Host, &self.host)],
        };
        let start = (page.saturating_sub(1) as usize).saturating_mul(PAGE_SIZE);
        let targets = || {
            sections.iter().flat_map(|&(scope, section)| {
                section.targets.iter().map(move |target| (scope, target))
            })
        };
        let error = sections
            .iter()
            .filter_map(|(_, section)| section.error.as_deref())
            .collect::<Vec<_>>()
            .join("\n");
        let error = (!error.is_empty()).then_some(error);
        let (rows, target, findings, count) = if let Some(key) = key {
            let matched = targets().find(|(_, target)| target.key == key);
            let target = matched.map(|(scope, target)| target.summary(scope));
            let findings = matched.map_or(&[][..], |(_, target)| target.findings.as_slice());
            let count = findings.len();
            let findings = findings
                .iter()
                .skip(start)
                .take(PAGE_SIZE)
                .collect::<Vec<_>>();
            (Vec::new(), target, findings, count)
        } else {
            let search = search
                .unwrap_or_default()
                .trim()
                .chars()
                .take(120)
                .collect::<String>()
                .to_lowercase();
            let mut matching = targets()
                .filter(|(_, target)| {
                    search.is_empty()
                        || target.name.to_lowercase().contains(&search)
                        || target.version.to_lowercase().contains(&search)
                        || target
                            .findings
                            .iter()
                            .any(|finding| finding.id.to_lowercase().contains(&search))
                })
                .collect::<Vec<_>>();
            matching.sort_by_cached_key(|(_, target)| {
                (
                    target.findings.is_empty(),
                    target.findings.iter().map(|finding| finding.severity).min(),
                    target.name.to_lowercase(),
                    target.key.as_str(),
                )
            });
            let count = matching.len();
            let rows = matching
                .into_iter()
                .skip(start)
                .take(PAGE_SIZE)
                .map(|(scope, target)| target.summary(scope))
                .collect::<Vec<_>>();
            (rows, None, Vec::new(), count)
        };
        json!({"rows": rows, "target": target, "findings": findings, "error": error,
            "more": count > start.saturating_add(PAGE_SIZE), "total": count})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn pages_rank_results_across_sources_before_pagination() {
        let target = |key: String, severity| Target {
            key: key.clone(),
            name: key,
            version: String::new(),
            container: None,
            error: None,
            findings: vec![Finding {
                severity,
                id: format!("CVE-{severity:?}"),
                package: String::new(),
                installed: String::new(),
                fixed: String::new(),
            }],
        };
        let report = Report {
            docker: Section {
                targets: (0..PAGE_SIZE)
                    .map(|i| target(format!("image-{i:02}"), Severity::High))
                    .collect(),
                ..Section::default()
            },
            host: Section {
                targets: vec![target("host-package".to_owned(), Severity::Critical)],
                ..Section::default()
            },
            ..Report::default()
        };
        let first = report.page(Scope::All, 1, None, None);
        assert_eq!(first["rows"][0]["scope"], "host");
        assert_eq!(first["rows"][1]["key"], "image-00");
        assert_eq!(first["more"], true);
        let next = report.page(Scope::All, 2, None, None);
        assert_eq!(next["rows"][0]["key"], "image-29");
        assert_eq!(next["more"], false);

        let search = report.page(Scope::All, 1, None, Some("cve-critical"));
        assert_eq!(search["total"], 1);
        assert_eq!(search["rows"][0]["key"], "host-package");
        assert_eq!(
            report.page(Scope::Docker, 1, None, None)["total"],
            PAGE_SIZE
        );
    }

    #[test]
    fn local_midnight_tracks_the_configured_zone_and_clock_changes() {
        let utc = |year, month, day, hour, minute| {
            Utc.with_ymd_and_hms(year, month, day, hour, minute, 0)
                .unwrap()
        };
        let now = utc(2026, 12, 19, 16, 0);
        assert_eq!(local_midnight(now, "Asia/Manila"), now.timestamp());
        assert_eq!(
            local_midnight(now, "UTC"),
            utc(2026, 12, 19, 0, 0).timestamp()
        );

        let spring = utc(2026, 3, 8, 18, 0);
        let after_spring = utc(2026, 3, 9, 18, 0);
        assert_eq!(
            local_midnight(after_spring, "America/New_York")
                - local_midnight(spring, "America/New_York"),
            23 * 60 * 60
        );
        let skipped_midnight = utc(2018, 11, 4, 12, 0);
        assert_eq!(
            local_midnight(skipped_midnight, "America/Sao_Paulo"),
            utc(2018, 11, 4, 3, 0).timestamp()
        );
    }
}
