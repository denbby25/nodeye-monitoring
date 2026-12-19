//! Monitoring rules and client contracts shared by Nodeye services.

pub mod activity;
pub mod alerts;
pub mod charts;
pub mod commands;
pub mod dashboard;
pub mod docker;
pub mod docker_alerts;
pub mod enrollment;
pub mod gateway;
pub mod image_checks;
pub mod operation_stream;
pub mod session;
pub mod subscriptions;
pub mod telemetry;
pub mod time_zone;
pub mod uptime;
pub mod uptime_heartbeat;
pub mod uptime_history;
pub mod uptime_settings;
pub mod views;

/// Bindings generated from the canonical Nodeye agent contract.
pub mod protocol {
    tonic::include_proto!("nodeye.agent.v1");
}

#[doc(hidden)]
pub mod fixtures;

pub mod vulnerabilities;
