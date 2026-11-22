//! boot-worker /browse/* client. The bearer is only ever sent to the allowed https host (unless the test override is on).
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use std::time::Duration;

pub const DEFAULT_BOOT_URL: &str = "https://boot.levantarlabs.com";

#[derive(Debug, Clone, Deserialize)]
pub struct ListItem {
    pub key: String,
    pub size: u64,
    pub uploaded: String,
}

pub trait Client {
    fn put(&self, key: &str, body: &[u8]) -> Result<()>;
    fn delete(&self, key: &str) -> Result<()>;
    /// Lists every object under `prefix` (follows cursors).
    fn list(&self, prefix: &str) -> Result<Vec<ListItem>>;
}

#[derive(Deserialize)]
struct ListResp {
    objects: Vec<ListItem>,
    #[serde(default)]
    truncated: bool,
    cursor: Option<String>,
}

pub struct HttpClient {
    base: String,
    token: String,
    http: reqwest::blocking::Client,
}

/// Resolve BOOT_URL from env, enforcing the host allow-list.
pub fn resolve_base_url() -> Result<String> {
    let url = std::env::var("BOOT_URL").unwrap_or_else(|_| DEFAULT_BOOT_URL.to_string());
    let allow = std::env::var("BOOT_AGENT_ALLOW_URL_OVERRIDE").map(|v| v == "1").unwrap_or(false);
    check_base_url(&url, allow)
}

/// Returns the normalized base URL, or an error if the bearer may not be sent there.
pub fn check_base_url(url: &str, allow_override: bool) -> Result<String> {
    let u = url.trim().trim_end_matches('/');
    if u == DEFAULT_BOOT_URL || allow_override {
        if !allow_override && !u.starts_with("https://") {
            bail!("refusing non-https URL");
        }
        return Ok(u.to_string());
    }
    bail!("refusing to send the bearer to {u}: only {DEFAULT_BOOT_URL} is allowed (set BOOT_AGENT_ALLOW_URL_OVERRIDE=1 for tests)")
}

impl HttpClient {
    pub fn new(base_url: &str, token: &str, allow_override: bool) -> Result<Self> {
        let base = check_base_url(base_url, allow_override)?;
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { base, token: token.trim().to_string(), http })
    }

    /// One retry on network error or 5xx.
    fn send(&self, build: impl Fn() -> reqwest::blocking::RequestBuilder) -> Result<reqwest::blocking::Response> {
        let mut last: Option<anyhow::Error> = None;
        for attempt in 0..2 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
            match build().bearer_auth(&self.token).send() {
                Ok(r) if r.status().is_server_error() => last = Some(anyhow!("server error {}", r.status())),
                Ok(r) => return Ok(r),
                Err(e) => last = Some(anyhow!("request failed: {}", e.without_url())),
            }
        }
        Err(last.unwrap())
    }
}

impl Client for HttpClient {
    fn put(&self, key: &str, body: &[u8]) -> Result<()> {
        let url = format!("{}/browse/{key}", self.base);
        let r = self.send(|| self.http.put(&url).body(body.to_vec()))?;
        if !r.status().is_success() {
            bail!("PUT {key}: HTTP {}", r.status());
        }
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<()> {
        let url = format!("{}/browse/{key}", self.base);
        let r = self.send(|| self.http.delete(&url))?;
        if !r.status().is_success() && r.status().as_u16() != 404 {
            bail!("DELETE {key}: HTTP {}", r.status());
        }
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<ListItem>> {
        let url = format!("{}/browse", self.base);
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..100 {
            let mut q = vec![("prefix", prefix.to_string()), ("limit", "1000".to_string())];
            if let Some(c) = &cursor {
                q.push(("cursor", c.clone()));
            }
            let r = self.send(|| self.http.get(&url).query(&q))?;
            if !r.status().is_success() {
                bail!("list {prefix}: HTTP {}", r.status());
            }
            let page: ListResp = r.json().context("parsing list response")?;
            out.extend(page.objects);
            match (page.truncated, page.cursor) {
                (true, Some(c)) => cursor = Some(c),
                _ => return Ok(out),
            }
        }
        bail!("list {prefix}: too many pages")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_other_hosts_without_override() {
        assert!(HttpClient::new("http://127.0.0.1:9", "t", false).is_err());
        assert!(HttpClient::new("https://evil.example.com", "t", false).is_err());
        assert!(HttpClient::new("https://boot.levantarlabs.com.evil.com", "t", false).is_err());
        assert!(HttpClient::new("http://boot.levantarlabs.com", "t", false).is_err());
        assert!(HttpClient::new("https://boot.levantarlabs.com/", "t", false).is_ok());
        assert!(HttpClient::new("http://127.0.0.1:9", "t", true).is_ok());
    }
}
