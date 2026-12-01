//! Declarative Postiz provisioning state schema and validation.

use std::collections::BTreeMap;
use std::path::{Component, PathBuf};

use anyhow::{Result, bail};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct State {
    pub url: String,
    pub database: String,
    #[serde(default = "default_allow_pending")]
    pub allow_pending: bool,
    #[serde(default)]
    pub tokens: BTreeMap<String, TokenSpec>,
    #[serde(default)]
    pub notify_units: Vec<String>,
}

const fn default_allow_pending() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct TokenSpec {
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub owner_email: Option<String>,
    pub path: PathBuf,
    pub owner: String,
    pub group: String,
    pub mode: String,
}

impl State {
    pub fn validate(&self) -> Result<()> {
        validate_url(&self.url)?;
        if !is_safe_pg_ident(&self.database) {
            bail!(
                "database {:?} must match [A-Za-z_][A-Za-z0-9_-]{{0,62}}",
                self.database
            );
        }
        for (name, token) in &self.tokens {
            if !is_token_name(name) {
                bail!("token name {name:?} must match [A-Za-z0-9._-]+");
            }
            token.validate(name)?;
        }
        for unit in &self.notify_units {
            if !is_safe_unit_name(unit) {
                bail!("notify_unit {unit:?} is not a valid systemd service/target unit name");
            }
        }
        Ok(())
    }
}

impl TokenSpec {
    pub fn validate(&self, name: &str) -> Result<()> {
        if let Some(org) = &self.organization
            && (org.is_empty() || org.chars().any(|c| c.is_control()))
        {
            bail!("token {name}: organization must be non-empty without control characters");
        }
        if let Some(email) = &self.owner_email
            && (email.is_empty() || !email.contains('@') || email.chars().any(|c| c.is_control()))
        {
            bail!("token {name}: owner_email must be a valid email without control characters");
        }
        if !self.path.is_absolute()
            || self
                .path
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            || self.path.starts_with("/nix/store")
        {
            bail!(
                "token {name}: path {} must be an absolute runtime path without `..` outside /nix/store",
                self.path.display()
            );
        }
        if !is_unix_principal(&self.owner) {
            bail!("token {name}: invalid owner {:?}", self.owner);
        }
        if !is_unix_principal(&self.group) {
            bail!("token {name}: invalid group {:?}", self.group);
        }
        let bits = self.mode_bits()?;
        if bits & 0o007 != 0 {
            bail!(
                "token {name}: mode {:?} must not grant world permissions",
                self.mode
            );
        }
        Ok(())
    }

    pub fn mode_bits(&self) -> Result<u32> {
        let trimmed = self.mode.trim();
        let digits = trimmed.strip_prefix('0').unwrap_or(trimmed);
        if digits.len() != 3 || !digits.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            bail!("mode {:?} must be 3 or 4 octal digits", self.mode);
        }
        Ok(u32::from_str_radix(digits, 8)?)
    }
}

pub fn validate_url(url: &str) -> Result<()> {
    let parsed = reqwest::Url::parse(url)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("url must not embed credentials");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        bail!("url must not include query or fragment");
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        bail!("url must be a bare origin without a path");
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let host = parsed.host_str().unwrap_or_default();
            if matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
                Ok(())
            } else {
                bail!("plain http url is only allowed for loopback hosts (got {host:?})")
            }
        }
        other => bail!("unsupported url scheme {other:?}"),
    }
}

fn is_safe_pg_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    s.len() <= 63
        && (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn is_token_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn is_unix_principal(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn is_safe_unit_name(s: &str) -> bool {
    (s.ends_with(".service") || s.ends_with(".target"))
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state() -> State {
        let mut tokens = BTreeMap::new();
        tokens.insert(
            "fleetix-hub".into(),
            TokenSpec {
                organization: None,
                owner_email: None,
                path: PathBuf::from("/var/lib/postiz-provision/tokens/fleetix-hub"),
                owner: "fleetix-hub".into(),
                group: "fleetix-hub".into(),
                mode: "0400".into(),
            },
        );
        State {
            url: "http://127.0.0.1:4247".into(),
            database: "postiz".into(),
            allow_pending: true,
            tokens,
            notify_units: vec!["fleetix-hub.service".into()],
        }
    }

    #[test]
    fn accepts_valid_state() {
        sample_state().validate().unwrap();
    }

    #[test]
    fn rejects_non_loopback_http() {
        let mut s = sample_state();
        s.url = "http://postiz.example.test".into();
        assert!(s.validate().is_err());
    }

    #[test]
    fn rejects_world_readable_mode() {
        let mut s = sample_state();
        s.tokens.get_mut("fleetix-hub").unwrap().mode = "0644".into();
        assert!(s.validate().is_err());
    }

    #[test]
    fn rejects_store_token_path() {
        let mut s = sample_state();
        s.tokens.get_mut("fleetix-hub").unwrap().path = PathBuf::from("/nix/store/x-token");
        assert!(s.validate().is_err());
    }

    #[test]
    fn rejects_bad_notify_unit() {
        let mut s = sample_state();
        s.notify_units = vec!["fleetix-hub.service; rm -rf /".into()];
        assert!(s.validate().is_err());
    }
}
