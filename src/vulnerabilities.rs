//! Vulnerability report contract and mobile projections.

use std::{collections::HashSet, time::Duration};

use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const LEGACY_MAX_REPORT: usize = 8 * 1024 * 1024;
pub const CHUNK_BYTES: usize = 128 * 1024;
pub const SCAN_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// A regular scan is due again at the next local midnight.
pub const DAILY_SCAN: i64 = -1;
pub const RETRY_INTERVAL: i64 = 60 * 60;
pub const MAX_RETRIES: i32 = 3;
pub const SCAN_LEASE: i64 = 31 * 60;
pub const PAGE_SIZE: usize = 30;

pub fn visible_scan_error(message: &str) -> bool {
    !matches!(
        message.trim(),
        "Scan report exceeded the supported size." | "Trivy report exceeded the supported size."
    )
}

/// Combine scan errors for the requested scope, showing repeated failures once.
pub fn scan_errors<'a>(messages: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let mut seen = HashSet::new();
    let error = messages
        .into_iter()
        .map(str::trim)
        .filter(|message| !message.is_empty() && visible_scan_error(message))
        .filter(|message| seen.insert(*message))
        .collect::<Vec<_>>()
        .join("\n");
    (!error.is_empty()).then_some(error)
}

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

impl Scope {
    pub fn filter(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Docker => Some("docker"),
            Self::Host => Some("host"),
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportSource {
    Docker,
    Host,
}

impl ReportSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Host => "host",
        }
    }
}

#[derive(Deserialize, Serialize)]
pub struct BatchTarget {
    pub source: ReportSource,
    pub group_key: String,
    pub key: String,
    pub name: String,
    pub version: String,
    pub container: Option<String>,
    pub error: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct BatchFinding {
    pub source: ReportSource,
    pub group_key: String,
    #[serde(flatten)]
    pub finding: Finding,
}

#[derive(Default, Deserialize, Serialize)]
pub struct ReportStatus {
    pub error: Option<String>,
    pub docker_error: Option<String>,
    pub host_error: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum ReportBatch {
    Targets(Vec<BatchTarget>),
    Findings(Vec<BatchFinding>),
    Complete(ReportStatus),
}

pub enum ScanResult {
    Legacy(Report),
    Batched(ReportStatus),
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

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub severity: Severity,
    pub id: String,
    pub package: String,
    pub installed: String,
    pub fixed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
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
    fn critical_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == Severity::Critical)
            .count()
    }

    fn summary(&self, scope: Scope) -> Value {
        json!({"key": self.key, "name": self.name, "version": self.version, "scope": scope,
            "container": self.container, "error": self.error,
            "findings": self.findings.len(), "critical": self.critical_count()})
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
        let critical_total: usize = self
            .docker
            .targets
            .iter()
            .chain(&self.host.targets)
            .map(Target::critical_count)
            .sum();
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
        let error = scan_errors(
            sections
                .iter()
                .filter_map(|(_, section)| section.error.as_deref()),
        );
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
                .filter(|(_, target)| !target.findings.is_empty() || target.error.is_some())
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
            "more": count > start.saturating_add(PAGE_SIZE), "total": count,
            "critical_total": critical_total})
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
                title: None,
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
    fn clean_targets_are_excluded_and_failed_targets_keep_their_errors() {
        let empty = |key: &str, error: Option<&str>| Target {
            key: key.to_owned(),
            name: key.to_owned(),
            version: String::new(),
            container: None,
            error: error.map(str::to_owned),
            findings: Vec::new(),
        };
        let mut affected = empty("affected", None);
        affected.findings.push(Finding {
            severity: Severity::High,
            id: "CVE-example".into(),
            package: "package".into(),
            installed: "1".into(),
            fixed: "2".into(),
            title: Some("Example vulnerability".into()),
        });
        let report = Report {
            docker: Section {
                targets: vec![
                    empty("clean", None),
                    empty("failed", Some("Trivy timed out.")),
                    empty("also-failed", Some("Trivy timed out.")),
                    affected,
                ],
                error: None,
            },
            ..Report::default()
        };
        let page = report.page(Scope::All, 1, None, None);
        assert_eq!(page["total"], 3);
        assert_eq!(page["rows"][0]["key"], "affected");
        assert_eq!(page["rows"][1]["key"], "also-failed");
        assert_eq!(page["rows"][1]["error"], "Trivy timed out.");
        assert_eq!(page["rows"][2]["key"], "failed");
        assert_eq!(page["critical_total"], 0);
        assert_eq!(page["error"], Value::Null);
        let detail = report.page(Scope::Docker, 1, Some("affected"), None);
        assert_eq!(detail["findings"][0]["title"], "Example vulnerability");
        assert_eq!(
            report.page(Scope::Docker, 1, None, Some("clean"))["total"],
            0
        );
        assert_eq!(
            report.page(Scope::Host, 1, None, None)["error"],
            Value::Null
        );
    }

    #[test]
    fn critical_total_covers_all_findings_regardless_of_page_or_filter() {
        let target = |key: &str, critical: usize| Target {
            key: key.to_owned(),
            name: key.to_owned(),
            version: String::new(),
            container: None,
            error: None,
            findings: (0..=critical)
                .map(|index| Finding {
                    severity: if index < critical {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    id: format!("CVE-{index}"),
                    package: key.to_owned(),
                    installed: String::new(),
                    fixed: String::new(),
                    title: None,
                })
                .collect(),
        };
        let report = Report {
            docker: Section {
                targets: (0..=PAGE_SIZE)
                    .map(|index| target(&format!("image-{index:02}"), 4))
                    .collect(),
                ..Section::default()
            },
            host: Section {
                targets: vec![target("host-package", 2)],
                ..Section::default()
            },
            ..Report::default()
        };
        let page = report.page(Scope::Docker, 2, None, None);
        assert_eq!(page["rows"].as_array().unwrap().len(), 1);
        assert_eq!(page["critical_total"], 126);
        let filtered = report.page(Scope::Host, 1, None, Some("no matches"));
        assert_eq!(filtered["total"], 0);
        assert_eq!(filtered["critical_total"], 126);
        assert_eq!(
            Report::default().page(Scope::All, 1, None, None)["critical_total"],
            0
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
