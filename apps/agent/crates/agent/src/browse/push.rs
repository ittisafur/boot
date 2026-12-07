//! browse-push: tabs -> doc -> skip if unchanged -> age encrypt -> PUT -> GC old keys.
use super::client::Client;
use super::crypto;
use crate::tabs::{profiles, BrowseTab, BrowseTabsDoc};
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct PushOpts {
    pub host: String,
    pub state_dir: PathBuf,
    pub keep_days: i64,
    pub dry_run: bool,
    /// home dir whose browser config (Local State, profiles.ini) names the profiles
    pub home: PathBuf,
}

#[derive(Debug, Default, PartialEq)]
pub struct PushReport {
    pub key: String,
    pub uploaded: bool,
    pub skipped_unchanged: bool,
    pub size: usize,
    pub deleted: Vec<String>,
    pub would_delete_note: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    hashes: BTreeMap<String, String>,
}

fn state_path(dir: &Path) -> PathBuf {
    dir.join("browse-state.json")
}

fn load_state(dir: &Path) -> State {
    std::fs::read(state_path(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_state(dir: &Path, st: &State) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let tmp = state_path(dir).with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(st)?)?;
    std::fs::rename(&tmp, state_path(dir))?;
    Ok(())
}

/// Object key for a timestamp (UTC date and hour).
pub fn key_for(host: &str, now: i64) -> String {
    let dt = DateTime::<Utc>::from_timestamp(now, 0).unwrap_or_default();
    format!("tabs/{host}/{}/{}.json.age", dt.format("%Y-%m-%d"), dt.format("%H"))
}

/// Hash of the tab set and its profile names (not capturedTs), so identical hours are not re-uploaded.
fn tabs_hash(tabs: &[BrowseTab], profs: &[profiles::ProfileInfo]) -> Result<String> {
    let mut h = Sha256::new();
    h.update(serde_json::to_vec(tabs)?);
    if !profs.is_empty() {
        h.update(serde_json::to_vec(profs)?);
    }
    Ok(hex::encode(h.finalize()))
}

/// Date embedded in `tabs/<host>/<YYYY-MM-DD>/<HH>.json.age`, only if the key belongs to `host`.
fn key_date(host: &str, key: &str) -> Option<NaiveDate> {
    let rest = key.strip_prefix(&format!("tabs/{host}/"))?;
    let (date, tail) = rest.split_once('/')?;
    if tail.contains('/') {
        return None;
    }
    NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()
}

pub fn push(client: &dyn Client, recipient: &str, tabs: Vec<BrowseTab>, opts: &PushOpts, now: i64) -> Result<PushReport> {
    let key = key_for(&opts.host, now);
    let profs = profiles::resolve(&tabs, &opts.home);
    let hash = tabs_hash(&tabs, &profs)?;
    let mut st = load_state(&opts.state_dir);
    let mut rep = PushReport { key: key.clone(), ..Default::default() };

    let doc = BrowseTabsDoc { version: 1, host: opts.host.clone(), captured_ts: now, tabs, profiles: profs };
    let ct = crypto::encrypt(recipient, &serde_json::to_vec(&doc)?)?;
    rep.size = ct.len();

    if st.hashes.get(&key) == Some(&hash) {
        rep.skipped_unchanged = true;
    } else if opts.dry_run {
        // nothing sent
    } else {
        client.put(&key, &ct).with_context(|| format!("uploading {key}"))?;
        rep.uploaded = true;
        st.hashes.insert(key.clone(), hash);
    }

    if opts.dry_run {
        rep.would_delete_note = Some("GC needs the remote listing; skipped in dry-run (no network)".into());
        return Ok(rep);
    }

    // GC: keys of this host older than keep_days (by date in the key). Never touches other hosts.
    let today = DateTime::<Utc>::from_timestamp(now, 0).unwrap_or_default().date_naive();
    let cutoff = today - Duration::days(opts.keep_days);
    let prefix = format!("tabs/{}/", opts.host);
    let gc = client.list(&prefix).and_then(|items| {
        for it in items {
            if let Some(d) = key_date(&opts.host, &it.key) {
                if d < cutoff {
                    client.delete(&it.key)?;
                    st.hashes.remove(&it.key);
                    rep.deleted.push(it.key);
                }
            }
        }
        Ok(())
    });
    // Drop stale local state entries too.
    st.hashes.retain(|k, _| key_date(&opts.host, k).is_none_or(|d| d >= cutoff));
    save_state(&opts.state_dir, &st)?;
    gc.context("garbage collection")?;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browse::client::{HttpClient, ListItem};
    use std::cell::RefCell;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    // 2026-11-22T14:30:00Z
    const NOW: i64 = 1_795_357_800;

    fn tab(url: &str) -> BrowseTab {
        BrowseTab {
            browser: "chrome".into(),
            profile: "Default".into(),
            window: 0,
            index: 0,
            title: "t".into(),
            url: url.into(),
            pinned: false,
            last_active_ts: None,
        }
    }

    #[derive(Default)]
    struct Fake {
        puts: RefCell<Vec<(String, Vec<u8>)>>,
        deletes: RefCell<Vec<String>>,
        listing: Vec<String>,
        listed: RefCell<Vec<String>>,
    }
    impl Client for Fake {
        fn put(&self, key: &str, body: &[u8]) -> Result<()> {
            self.puts.borrow_mut().push((key.into(), body.to_vec()));
            Ok(())
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.deletes.borrow_mut().push(key.into());
            Ok(())
        }
        fn list(&self, prefix: &str) -> Result<Vec<ListItem>> {
            self.listed.borrow_mut().push(prefix.into());
            Ok(self.listing.iter().map(|k| ListItem { key: k.clone(), size: 1, uploaded: String::new() }).collect())
        }
    }

    fn opts(dir: &Path) -> PushOpts {
        PushOpts { host: "pc".into(), state_dir: dir.to_path_buf(), keep_days: 8, dry_run: false, home: dir.to_path_buf() }
    }

    #[test]
    fn key_path_from_fixed_clock() {
        assert_eq!(key_for("pc", NOW), "tabs/pc/2026-11-22/14.json.age");
    }

    #[test]
    fn uploads_decryptable_doc_then_skips_unchanged() {
        let d = tempfile::tempdir().unwrap();
        let (secret, recip) = crypto::generate_identity();
        let f = Fake::default();
        let r = push(&f, &recip, vec![tab("https://a.test/")], &opts(d.path()), NOW).unwrap();
        assert!(r.uploaded);
        let puts = f.puts.borrow();
        assert_eq!(puts[0].0, "tabs/pc/2026-11-22/14.json.age");
        let doc: BrowseTabsDoc = serde_json::from_slice(&crypto::decrypt(&secret, &puts[0].1).unwrap()).unwrap();
        assert_eq!((doc.version, doc.host.as_str(), doc.captured_ts), (1, "pc", NOW));
        drop(puts);
        // same hour, same tabs, later clock -> skipped
        let r = push(&f, &recip, vec![tab("https://a.test/")], &opts(d.path()), NOW + 600).unwrap();
        assert!(r.skipped_unchanged && !r.uploaded);
        assert_eq!(f.puts.borrow().len(), 1);
        // changed tabs -> overwritten
        let r = push(&f, &recip, vec![tab("https://b.test/")], &opts(d.path()), NOW + 900).unwrap();
        assert!(r.uploaded);
        assert_eq!(f.puts.borrow().len(), 2);
        // next hour, same tabs -> new key uploaded
        let r = push(&f, &recip, vec![tab("https://b.test/")], &opts(d.path()), NOW + 3600).unwrap();
        assert!(r.uploaded && r.key.ends_with("/15.json.age"));
    }

    #[test]
    fn gc_deletes_only_old_keys_of_this_host() {
        let d = tempfile::tempdir().unwrap();
        let (_, recip) = crypto::generate_identity();
        let f = Fake {
            listing: vec![
                "tabs/pc/2026-11-10/03.json.age".into(), // old -> delete
                "tabs/pc/2026-11-14/23.json.age".into(), // exactly cutoff (22-8=14) -> keep
                "tabs/pc/2026-11-22/14.json.age".into(), // new
                "tabs/pc/garbage".into(),                // unparseable -> keep
                "tabs/pc2/2026-01-01/00.json.age".into(), // other host with shared prefix text -> keep
                "tabs/laptop/2026-01-01/00.json.age".into(), // other host -> keep
            ],
            ..Default::default()
        };
        let r = push(&f, &recip, vec![tab("https://a.test/")], &opts(d.path()), NOW).unwrap();
        assert_eq!(*f.deletes.borrow(), vec!["tabs/pc/2026-11-10/03.json.age".to_string()]);
        assert_eq!(r.deleted.len(), 1);
        assert_eq!(*f.listed.borrow(), vec!["tabs/pc/".to_string()]);
    }

    #[test]
    fn dry_run_does_nothing() {
        struct Boom;
        impl Client for Boom {
            fn put(&self, _: &str, _: &[u8]) -> Result<()> {
                panic!("network")
            }
            fn delete(&self, _: &str) -> Result<()> {
                panic!("network")
            }
            fn list(&self, _: &str) -> Result<Vec<ListItem>> {
                panic!("network")
            }
        }
        let d = tempfile::tempdir().unwrap();
        let (_, recip) = crypto::generate_identity();
        let mut o = opts(d.path());
        o.dry_run = true;
        let r = push(&Boom, &recip, vec![tab("https://a.test/")], &o, NOW).unwrap();
        assert!(!r.uploaded && r.size > 0);
        assert!(!state_path(d.path()).exists());
    }

    type Seen = Arc<Mutex<Vec<(String, String, Option<String>, Vec<u8>)>>>;

    fn mock_server(list_body: String) -> (String, Seen) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let seen: Seen = Arc::default();
        let s2 = seen.clone();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut c) = conn else { break };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let (head_end, clen) = loop {
                    let n = c.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break (0, 0);
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..p]).to_lowercase();
                        let cl = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                            .unwrap_or(0);
                        break (p + 4, cl);
                    }
                };
                if head_end == 0 {
                    continue;
                }
                while buf.len() < head_end + clen {
                    let n = c.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let mut first = head.lines().next().unwrap().split(' ');
                let method = first.next().unwrap().to_string();
                let path = first.next().unwrap().to_string();
                let auth = head
                    .lines()
                    .find_map(|l| l.to_lowercase().starts_with("authorization:").then(|| l[14..].trim().to_string()));
                s2.lock().unwrap().push((method.clone(), path, auth, buf[head_end..].to_vec()));
                let (code, body) = match method.as_str() {
                    "PUT" => ("201 Created", r#"{"ok":true}"#.to_string()),
                    "GET" => ("200 OK", list_body.clone()),
                    _ => ("200 OK", r#"{"ok":true}"#.to_string()),
                };
                let _ = write!(
                    c,
                    "HTTP/1.1 {code}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (base, seen)
    }

    #[test]
    fn mock_server_sees_bearer_and_only_ciphertext() {
        let list = r#"{"objects":[{"key":"tabs/pc/2026-01-01/00.json.age","size":5,"uploaded":"x"},{"key":"tabs/other/2026-01-01/00.json.age","size":5,"uploaded":"x"}],"truncated":false}"#;
        let (base, seen) = mock_server(list.to_string());
        let d = tempfile::tempdir().unwrap();
        let (secret, recip) = crypto::generate_identity();
        let client = HttpClient::new(&base, "s3cret-token", true).unwrap();
        push(&client, &recip, vec![tab("https://very-private.example/path?q=1")], &opts(d.path()), NOW).unwrap();
        let seen = seen.lock().unwrap();
        let put = seen.iter().find(|r| r.0 == "PUT").unwrap();
        assert_eq!(put.1, "/browse/tabs/pc/2026-11-22/14.json.age");
        assert_eq!(put.2.as_deref(), Some("Bearer s3cret-token"));
        assert!(!String::from_utf8_lossy(&put.3).contains("very-private"));
        let plain = crypto::decrypt(&secret, &put.3).unwrap();
        assert!(String::from_utf8_lossy(&plain).contains("very-private.example"));
        let list_req = seen.iter().find(|r| r.0 == "GET").unwrap();
        assert!(list_req.1.starts_with("/browse?prefix=tabs%2Fpc%2F") || list_req.1.starts_with("/browse?prefix=tabs/pc/"));
        let dels: Vec<_> = seen.iter().filter(|r| r.0 == "DELETE").collect();
        assert_eq!(dels.len(), 1);
        assert_eq!(dels[0].1, "/browse/tabs/pc/2026-01-01/00.json.age");
        assert!(dels[0].2.is_some());
    }
}
