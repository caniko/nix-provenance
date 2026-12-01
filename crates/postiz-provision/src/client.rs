//! Loopback HTTP readiness and live API-key verification against Postiz.

use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use reqwest::StatusCode;
use reqwest::blocking::Client;

pub struct PostizClient {
    base_url: String,
    http: Client,
}

impl PostizClient {
    pub fn new(base_url: &str) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building HTTP client")?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            http,
        })
    }

    /// Wait until Postiz's unauthenticated queue health probe returns HTTP 200.
    pub fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let url = format!("{}/monitor/queue/main", self.base_url);
        let deadline = Instant::now() + timeout;
        loop {
            match self.http.get(&url).send() {
                Ok(resp) if resp.status() == StatusCode::OK => return Ok(()),
                Ok(resp) if Instant::now() >= deadline => {
                    bail!(
                        "Postiz readiness probe {url} returned HTTP {}",
                        resp.status()
                    );
                }
                Err(err) if Instant::now() >= deadline => {
                    return Err(err).with_context(|| format!("Postiz readiness probe {url}"));
                }
                _ => std::thread::sleep(Duration::from_secs(1)),
            }
        }
    }

    /// Verify that Postiz accepts `api_key` on `/public/v1/integrations`.
    /// Never logs the key or response body.
    pub fn verify_api_key(&self, api_key: &str) -> Result<()> {
        let url = format!("{}/public/v1/integrations", self.base_url);
        let resp = self
            .http
            .get(&url)
            .header("Authorization", api_key)
            .send()
            .with_context(|| format!("verifying Postiz API key against {url}"))?;
        if resp.status() != StatusCode::OK {
            bail!(
                "Postiz rejected gathered API key on {url} with HTTP {}",
                resp.status()
            );
        }
        Ok(())
    }
}
