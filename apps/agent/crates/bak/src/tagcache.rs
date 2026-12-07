//! `<state>/tag-sizes.json`: per tag, the local snapshot count and the raw-data size of its latest snapshot. Port of
//! bash's embedded python (`tag_cache_refresh` / `tag_cache_get`), writing the same bytes python's `json.dump` would
//! (key order kept, `", "` / `": "` separators, ASCII-only escapes).
use crate::ctx::{now, Ctx};
use boot_core::config::ALL_TAGS;
use boot_core::proc::Io;
use boot_core::restic::{parse_snapshots, parse_stats_total, Call, Snapshot};
use boot_core::sync::OrderedMap;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// A cache entry: an object (order kept) or anything else (replaced by {} when refreshed, ignored when read).
#[derive(Deserialize, Debug, Clone)]
#[serde(untagged)]
pub enum Entry {
    Obj(OrderedMap<Value>),
    Other(Value),
}

fn load(path: &std::path::Path) -> Option<OrderedMap<Entry>> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// `tag_cache_get`: tag -> (snapshots, sizeBytes), each only when a non-negative integer.
pub fn get(ctx: &Ctx) -> HashMap<String, (Option<u64>, Option<u64>)> {
    let mut out = HashMap::new();
    for (t, e) in load(&ctx.state("tag-sizes.json")).map(|m| m.0).unwrap_or_default() {
        if let Entry::Obj(e) = e {
            let n = |k: &str| e.get(k).and_then(Value::as_u64);
            out.insert(t, (n("snapshots"), n("sizeBytes")));
        }
    }
    out
}

/// python `int(v or 0)` for the cached sizeTs; None = python would raise (the refresh then writes nothing).
fn py_int(v: Option<&Value>) -> Option<i64> {
    match v {
        None | Some(Value::Null) => Some(0),
        Some(Value::Bool(b)) => Some(*b as i64),
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)),
        Some(Value::String(s)) if s.is_empty() => Some(0),
        Some(Value::String(s)) => s.trim().parse().ok(),
        Some(Value::Array(a)) if a.is_empty() => Some(0),
        Some(Value::Object(o)) if o.is_empty() => Some(0),
        _ => None,
    }
}

/// `tag_cache_refresh budget`: best effort and silent. Skips when restic or the local repo is missing or the repo
/// holds locks; within `budget`, one snapshot listing plus a `stats` for each tag whose size is older than the TTL.
pub fn refresh(ctx: &Ctx, budget: Duration) {
    if !ctx.has_restic() || !ctx.cfg.local_repo.is_dir() {
        return;
    }
    if std::fs::read_dir(ctx.cfg.local_repo.join("locks")).map(|mut d| d.next().is_some()).unwrap_or(false) {
        return;
    }
    let deadline = Instant::now() + budget;
    let local = ctx.local();
    let run = |args: &[&str]| -> Option<Vec<u8>> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left <= Duration::from_millis(500) {
            return None;
        }
        let mut a = vec!["--no-lock"];
        a.extend_from_slice(args);
        // a short kill grace keeps the whole refresh inside its budget
        let o = ctx.restic().run(
            Call::new(&local, a).timeout(Some(left)).kill_after(Some(Duration::from_secs(1))).io(Io::Capture, Io::Capture),
        );
        o.ok().then_some(o.stdout)
    };
    let path = ctx.state("tag-sizes.json");
    let mut cache = load(&path).unwrap_or_default();
    let Some(snaps) = run(&["snapshots", "--json"]).and_then(|o| parse_snapshots(&o).ok()) else { return };
    let now = now();
    for t in ALL_TAGS {
        let mut mine: Vec<&Snapshot> = snaps.iter().filter(|s| s.has_tag(t)).collect();
        mine.sort_by(|a, b| a.time.cmp(&b.time));
        let mut e = match cache.get(t) {
            Some(Entry::Obj(m)) => m.clone(),
            _ => OrderedMap::default(),
        };
        e.insert("snapshots", Value::from(mine.len()));
        match mine.last() {
            None => {
                for k in ["sizeBytes", "sizeTs", "id"] {
                    e.remove(k);
                }
            }
            Some(latest) => {
                let Some(size_ts) = py_int(e.get("sizeTs")) else { return };
                if now - size_ts >= ctx.cfg.tag_size_ttl || e.get("sizeBytes").is_none() {
                    let total = run(&["stats", "--mode", "raw-data", "--json", &latest.id]).and_then(|o| parse_stats_total(&o));
                    if let Some(n) = total {
                        e.insert("sizeBytes", Value::Number(n));
                        e.insert("sizeTs", Value::from(now));
                        e.insert("id", Value::from(latest.id.chars().take(8).collect::<String>()));
                    }
                }
            }
        }
        cache.insert(t, Entry::Obj(e));
    }
    let tmp = ctx.state("tag-sizes.json.new");
    if std::fs::write(&tmp, py_dump_cache(&cache)).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

fn py_dump_cache(c: &OrderedMap<Entry>) -> String {
    let mut s = String::from("{");
    for (i, (k, e)) in c.0.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        py_str(&mut s, k);
        s.push_str(": ");
        match e {
            Entry::Obj(m) => py_obj(&mut s, m.0.iter().map(|(k, v)| (k.as_str(), v))),
            Entry::Other(v) => py_val(&mut s, v),
        }
    }
    s.push('}');
    s
}

fn py_obj<'a>(s: &mut String, items: impl Iterator<Item = (&'a str, &'a Value)>) {
    s.push('{');
    for (i, (k, v)) in items.enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        py_str(s, k);
        s.push_str(": ");
        py_val(s, v);
    }
    s.push('}');
}

/// python `json.dumps` defaults for one value.
pub fn py_val(s: &mut String, v: &Value) {
    match v {
        Value::Null => s.push_str("null"),
        Value::Bool(b) => s.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => s.push_str(&n.to_string()),
        Value::String(x) => py_str(s, x),
        Value::Array(a) => {
            s.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    s.push_str(", ");
                }
                py_val(s, x);
            }
            s.push(']');
        }
        Value::Object(o) => py_obj(s, o.iter().map(|(k, v)| (k.as_str(), v))),
    }
}

fn py_str(s: &mut String, x: &str) {
    s.push('"');
    for c in x.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            '\u{8}' => s.push_str("\\b"),
            '\u{c}' => s.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    s.push_str(&format!("\\u{:04x}", u));
                }
            }
            c => s.push(c),
        }
    }
    s.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dump_matches_python_json_dump() {
        let raw = r#"{"works": {"snapshots": 3, "sizeBytes": 10, "sizeTs": 5, "id": "abcdef12", "x": [1, "é\n"]}, "tabs": 7}"#;
        let c: OrderedMap<Entry> = serde_json::from_str(raw).unwrap();
        // python3 -c 'import json;print(json.dumps(json.loads(RAW)))' gives exactly this
        assert_eq!(
            py_dump_cache(&c),
            r#"{"works": {"snapshots": 3, "sizeBytes": 10, "sizeTs": 5, "id": "abcdef12", "x": [1, "\u00e9\n"]}, "tabs": 7}"#
        );
        let mut s = String::new();
        py_str(&mut s, "😀\u{7f}");
        assert_eq!(s, r#""\ud83d\ude00\u007f""#);
    }

    #[test]
    fn py_int_like_python() {
        assert_eq!(py_int(None), Some(0));
        assert_eq!(py_int(Some(&Value::from(12))), Some(12));
        assert_eq!(py_int(Some(&Value::from(" 7 "))), Some(7));
        assert_eq!(py_int(Some(&Value::from(""))), Some(0));
        assert_eq!(py_int(Some(&Value::from("x"))), None);
        assert_eq!(py_int(Some(&serde_json::json!(2.9))), Some(2));
    }
}
