//! Registry identity and validation shared by the consoles and agents.
use crate::protocol::RegistryCredential;
use serde::Deserialize;
use url::{Host, Url};

pub const MAX_CREDENTIALS: i64 = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialInput {
    pub registry: String,
    pub username: String,
    pub password: String,
}

impl CredentialInput {
    pub fn validate(self) -> Result<RegistryCredential, &'static str> {
        let registry = normalize_registry(&self.registry).ok_or("invalid_registry")?;
        let username = self.username.trim().to_owned();
        if username.is_empty()
            || username.len() > 256
            || username.contains(':')
            || username.chars().any(char::is_control)
        {
            return Err("invalid_registry_username");
        }
        if self.password.is_empty()
            || self.password.len() > 4096
            || self.password.chars().any(char::is_control)
        {
            return Err("invalid_registry_password");
        }
        Ok(RegistryCredential {
            registry,
            username,
            password: self.password,
        })
    }
}

/// Canonical registry host (and explicit port), never a repository or URL path.
pub fn normalize_registry(value: &str) -> Option<String> {
    let value = value.trim();
    let value = value
        .strip_prefix("https://")
        .unwrap_or(value)
        .trim_end_matches('/');
    if value.is_empty()
        || value.len() > 255
        || value.contains(['/', '@', '?', '#', '\\', '%'])
        || value.chars().any(char::is_whitespace)
    {
        return None;
    }
    let url = Url::parse(&format!("docker://{value}")).ok()?;
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = match url.host()? {
        Host::Domain(host)
            if host.eq_ignore_ascii_case("localhost")
                || host.contains('.')
                || url.port().is_some() =>
        {
            host.to_ascii_lowercase()
        }
        Host::Ipv4(host) => host.to_string(),
        Host::Ipv6(host) => format!("[{host}]"),
        _ => return None,
    };
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return None;
    }
    if let Some(port) = url.port() {
        return Some(format!("{host}:{port}"));
    }
    Some(match host.as_str() {
        "index.docker.io" | "registry-1.docker.io" => "docker.io".into(),
        _ => host,
    })
}

pub fn reference_registry(reference: &str) -> Option<String> {
    if reference.starts_with("sha256:") || reference.starts_with('<') {
        return None;
    }
    if let Some((host, _)) = reference.split_once('/')
        && (host.contains(['.', ':'])
            || host.eq_ignore_ascii_case("localhost")
            || host.bytes().any(|byte| byte.is_ascii_uppercase()))
    {
        return normalize_registry(host);
    }
    Some("docker.io".into())
}

pub fn operation_reference<'a>(inventory: &'a serde_json::Value, target: &str) -> Option<&'a str> {
    inventory["containers"]
        .as_array()?
        .iter()
        .find(|item| item["id"] == target)?["image"]
        .as_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registry_matching_keeps_ports_and_rejects_paths() {
        assert_eq!(
            normalize_registry("https://GHCR.IO/"),
            Some("ghcr.io".into())
        );
        assert_eq!(
            reference_registry("my-user/image:edge"),
            Some("docker.io".into())
        );
        assert_eq!(
            reference_registry("index.docker.io/team/image"),
            Some("docker.io".into())
        );
        assert_eq!(
            normalize_registry("registry:5000"),
            Some("registry:5000".into())
        );
        assert_eq!(
            reference_registry("registry:5000/team/image"),
            Some("registry:5000".into())
        );
        assert_eq!(
            reference_registry("registry.example:443/team/image"),
            Some("registry.example:443".into())
        );
        assert_eq!(
            reference_registry("registry.example/team/image"),
            Some("registry.example".into())
        );
        for invalid in [
            "https://user:pass@registry.example",
            "registry.example/team",
            "http://registry.example",
            "registry.example?hello",
            "registry.example#hello",
        ] {
            assert!(normalize_registry(invalid).is_none());
        }
        assert_eq!(reference_registry("sha256:abc"), None);
    }
}
