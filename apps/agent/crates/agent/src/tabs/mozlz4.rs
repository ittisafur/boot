//! Firefox `recovery.jsonlz4` / `previous.jsonlz4` (mozLz40 container: magic, u32 LE size, lz4 block).
use super::BrowseTab;
use serde_json::Value;
use std::path::Path;

const MAGIC: &[u8; 8] = b"mozLz40\0";
const MAX_DECOMPRESSED: usize = 256 * 1024 * 1024;

pub fn decode(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 12 || &data[..8] != MAGIC {
        return None;
    }
    let size = u32::from_le_bytes(data[8..12].try_into().ok()?) as usize;
    if size > MAX_DECOMPRESSED {
        return None;
    }
    lz4_flex::block::decompress(&data[12..], size).ok()
}

pub fn encode(json: &[u8]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(&lz4_flex::block::compress(json));
    out
}

pub fn extract_backups_dir(dir: &Path, profile: &str) -> Vec<BrowseTab> {
    for name in ["recovery.jsonlz4", "previous.jsonlz4"] {
        let Ok(data) = std::fs::read(dir.join(name)) else { continue };
        let Some(json) = decode(&data) else { continue };
        let Ok(doc) = serde_json::from_slice::<Value>(&json) else { continue };
        return parse_session(&doc, profile);
    }
    Vec::new()
}

pub fn parse_session(doc: &Value, profile: &str) -> Vec<BrowseTab> {
    let mut out = Vec::new();
    let Some(windows) = doc.get("windows").and_then(Value::as_array) else { return out };
    for (w, win) in windows.iter().enumerate() {
        let Some(tabs) = win.get("tabs").and_then(Value::as_array) else { continue };
        for (i, tab) in tabs.iter().enumerate() {
            let Some(entries) = tab.get("entries").and_then(Value::as_array) else { continue };
            if entries.is_empty() {
                continue;
            }
            let idx = tab
                .get("index")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .unwrap_or(entries.len())
                .clamp(1, entries.len());
            let e = &entries[idx - 1];
            let url = e.get("url").and_then(Value::as_str).unwrap_or("");
            if url.is_empty() {
                continue;
            }
            out.push(BrowseTab {
                browser: "firefox".into(),
                profile: profile.into(),
                window: w as u32,
                index: i as u32,
                title: e.get("title").and_then(Value::as_str).unwrap_or("").into(),
                url: url.into(),
                pinned: tab.get("pinned").and_then(Value::as_bool).unwrap_or(false),
                last_active_ts: tab.get("lastAccessed").and_then(Value::as_i64).map(|ms| ms / 1000),
            });
        }
    }
    out
}
