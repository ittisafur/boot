//! boot-worker HTTP client (/browse/*, /sync/*). The bearer is only ever sent to the allowed https host (unless the
//! test override is on); redirects are never followed.
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const DEFAULT_BOOT_URL: &str = "https://boot.ittisafur.com";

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
        Self::with_timeout(base_url, token, allow_override, Duration::from_secs(15))
    }

    /// Like `new`, with a different whole-request timeout.
    pub fn with_timeout(base_url: &str, token: &str, allow_override: bool, timeout: Duration) -> Result<Self> {
        let base = check_base_url(base_url, allow_override)?;
        let http = reqwest::blocking::Client::builder()
            .timeout(timeout)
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

    /// POSTs `body` as JSON to `path` (absolute, e.g. `/sync/status`) and returns the HTTP status of any non-5xx
    /// response. Network errors and 5xx (after the one retry) are errors. Neither the token nor the URL is logged.
    pub fn post_json(&self, path: &str, body: &impl Serialize) -> Result<u16> {
        if !path.starts_with('/') {
            bail!("post_json: path must start with '/'");
        }
        let url = format!("{}{path}", self.base);
        let json = serde_json::to_vec(body).context("serializing request body")?;
        let r = self.send(|| {
            self.http.post(&url).header(reqwest::header::CONTENT_TYPE, "application/json").body(json.clone())
        })?;
        Ok(r.status().as_u16())
    }
}

impl HttpClient {
    /// One POST of `body` as JSON to `path` (absolute), no retry: returns whatever HTTP status came back (5xx
    /// included). Err on a network error or timeout. Neither the token nor the URL is logged.
    pub fn post_json_once(&self, path: &str, body: &impl Serialize) -> Result<u16> {
        if !path.starts_with('/') {
            bail!("post_json_once: path must start with '/'");
        }
        let url = format!("{}{path}", self.base);
        let json = serde_json::to_vec(body).context("serializing request body")?;
        let r = self
            .http
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .bearer_auth(&self.token)
            .body(json)
            .send()
            .map_err(|e| anyhow!("request failed: {}", e.without_url()))?;
        Ok(r.status().as_u16())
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
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[test]
    fn refuses_other_hosts_without_override() {
        assert!(HttpClient::new("http://127.0.0.1:9", "t", false).is_err());
        assert!(HttpClient::new("https://evil.example.com", "t", false).is_err());
        assert!(HttpClient::new("https://boot.ittisafur.com.evil.com", "t", false).is_err());
        assert!(HttpClient::new("http://boot.ittisafur.com", "t", false).is_err());
        assert!(HttpClient::new("https://boot.ittisafur.com/", "t", false).is_ok());
        assert!(HttpClient::new("http://127.0.0.1:9", "t", true).is_ok());
    }

    /// Serves `responses` (status lines, in order) to sequential connections and records each raw request.
    fn mock_server(responses: Vec<&'static str>) -> (String, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let s2 = seen.clone();
        std::thread::spawn(move || {
            for (conn, status) in l.incoming().zip(responses) {
                let Ok(mut c) = conn else { break };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = c.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..p]).to_lowercase();
                        let clen = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                            .unwrap_or(0);
                        if buf.len() >= p + 4 + clen {
                            break;
                        }
                    }
                }
                s2.lock().unwrap().push(String::from_utf8_lossy(&buf).to_string());
                let body = r#"{"ok":true}"#;
                let _ = write!(
                    c,
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (base, seen)
    }

    #[test]
    fn post_json_sends_bearer_and_json_and_returns_status() {
        let (base, seen) = mock_server(vec!["202 Accepted"]);
        let client = HttpClient::new(&base, " s3cret-token\n", true).unwrap();
        let status = client.post_json("/sync/status", &serde_json::json!({"host": "pc", "ok": true})).unwrap();
        assert_eq!(status, 202);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let req = &seen[0];
        assert!(req.starts_with("POST /sync/status HTTP/1.1\r\n"));
        let lower = req.to_lowercase();
        assert!(lower.contains("\r\nauthorization: bearer s3cret-token\r\n"));
        assert!(lower.contains("\r\ncontent-type: application/json\r\n"));
        let body = &req[req.find("\r\n\r\n").unwrap() + 4..];
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(v, serde_json::json!({"host": "pc", "ok": true}));
    }

    #[test]
    fn post_json_returns_4xx_and_retries_5xx_once() {
        let (base, _) = mock_server(vec!["401 Unauthorized"]);
        let client = HttpClient::new(&base, "t", true).unwrap();
        assert_eq!(client.post_json("/sync/status", &serde_json::json!({})).unwrap(), 401);

        let (base, seen) = mock_server(vec!["503 Service Unavailable", "200 OK"]);
        let client = HttpClient::new(&base, "t", true).unwrap();
        assert_eq!(client.post_json("/sync/status", &serde_json::json!({})).unwrap(), 200);
        assert_eq!(seen.lock().unwrap().len(), 2);

        let (base, _) = mock_server(vec!["500 Internal Server Error", "500 Internal Server Error"]);
        let client = HttpClient::new(&base, "s3cret-token", true).unwrap();
        let err = client.post_json("/sync/status", &serde_json::json!({})).unwrap_err().to_string();
        assert!(err.contains("500") && !err.contains("s3cret-token"));
    }

    #[test]
    fn post_json_once_does_not_retry() {
        let (base, seen) = mock_server(vec!["503 Service Unavailable", "200 OK"]);
        let client = HttpClient::with_timeout(&base, "t", true, Duration::from_secs(5)).unwrap();
        assert_eq!(client.post_json_once("/sync/status", &serde_json::json!({})).unwrap(), 503);
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert!(client.post_json_once("sync/status", &serde_json::json!({})).is_err());
    }

    #[test]
    fn post_json_refuses_relative_paths() {
        // "@evil.example/x" appended to the base would turn the pinned host into userinfo.
        let client = HttpClient::new("https://boot.ittisafur.com", "t", false).unwrap();
        assert!(client.post_json("@evil.example/x", &serde_json::json!({})).is_err());
        assert!(client.post_json("sync/status", &serde_json::json!({})).is_err());
    }
}
