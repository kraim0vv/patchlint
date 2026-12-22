//! Security primitives shared by future PatchLint Rust scanners.
//!
//! The first crate deliberately has a small surface area. It centralizes target
//! validation and redirect policy before the HTTP engine is migrated, so every
//! future transport uses the same rules.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanTarget {
    pub url: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TargetError {
    #[error("target URL is empty")]
    Empty,
    #[error("only http and https targets are supported")]
    UnsupportedScheme,
    #[error("target URL must include a hostname")]
    MissingHost,
    #[error("target URLs must not contain embedded credentials")]
    EmbeddedCredentials,
    #[error("target URL must not contain a fragment")]
    FragmentNotAllowed,
}

/// Parse a user supplied target into the canonical representation used by the
/// scanner. Credentials and fragments are rejected instead of being silently
/// stripped, because surprising normalization is dangerous in audit tooling.
pub fn parse_target(input: &str) -> Result<ScanTarget, TargetError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(TargetError::Empty);
    }

    let candidate = if input.contains("://") {
        input.to_owned()
    } else {
        format!("http://{input}")
    };
    let parsed = Url::parse(&candidate).map_err(|_| TargetError::MissingHost)?;

    match parsed.scheme() {
        "http" | "https" => {}
        _ => return Err(TargetError::UnsupportedScheme),
    }
    if parsed.host_str().is_none() {
        return Err(TargetError::MissingHost);
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(TargetError::EmbeddedCredentials);
    }
    if parsed.fragment().is_some() {
        return Err(TargetError::FragmentNotAllowed);
    }

    let port = parsed
        .port_or_known_default()
        .expect("http and https always have a known default port");
    Ok(ScanTarget {
        url: parsed.to_string(),
        scheme: parsed.scheme().to_owned(),
        host: parsed.host_str().unwrap().to_owned(),
        port,
    })
}

/// Redirects are accepted only when they stay on the exact origin selected by
/// the operator. This prevents a scan from silently crossing to another host.
pub fn allow_redirect(origin: &ScanTarget, location: &str) -> bool {
    let Ok(next) = Url::parse(location) else {
        return false;
    };
    next.scheme() == origin.scheme
        && next.host_str() == Some(origin.host.as_str())
        && next.port_or_known_default() == Some(origin.port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_host_only_input() {
        let target = parse_target("example.test").unwrap();
        assert_eq!(target.url, "http://example.test/");
        assert_eq!(target.port, 80);
    }

    #[test]
    fn refuses_credentials_and_fragments() {
        assert_eq!(
            parse_target("https://user:password@example.test"),
            Err(TargetError::EmbeddedCredentials)
        );
        assert_eq!(
            parse_target("https://example.test/#secret"),
            Err(TargetError::FragmentNotAllowed)
        );
    }

    #[test]
    fn redirect_must_stay_on_origin() {
        let origin = parse_target("https://example.test:8443").unwrap();
        assert!(allow_redirect(&origin, "https://example.test:8443/login"));
        assert!(!allow_redirect(&origin, "https://other.test:8443/login"));
        assert!(!allow_redirect(&origin, "http://example.test:8443/login"));
    }
}
