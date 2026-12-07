//! Chromium SNSS session files (`Session_<ts>`). Never panics on corrupt input.
use super::BrowseTab;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

const SET_TAB_WINDOW: u8 = 0;
const SET_TAB_INDEX_IN_WINDOW: u8 = 2;
const PRUNED_FROM_BACK: u8 = 5;
const UPDATE_TAB_NAVIGATION: u8 = 6;
const SET_SELECTED_NAVIGATION_INDEX: u8 = 7;
const SET_PINNED_STATE: u8 = 12;
const TAB_CLOSED: u8 = 16;
const WINDOW_CLOSED: u8 = 17;
const LAST_ACTIVE_TIME: u8 = 21;

/// Seconds between 1601-01-01 and 1970-01-01.
const WINDOWS_EPOCH_OFFSET: i64 = 11_644_473_600;

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.p.checked_add(n)?;
        let s = self.b.get(self.p..end)?;
        self.p = end;
        Some(s)
    }
    fn i32(&mut self) -> Option<i32> {
        Some(i32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn align(&mut self) {
        self.p = (self.p + 3) & !3;
    }
    fn string(&mut self) -> Option<String> {
        let n = usize::try_from(self.i32()?).ok()?;
        let s = String::from_utf8_lossy(self.take(n)?).into_owned();
        self.align();
        Some(s)
    }
    fn string16(&mut self) -> Option<String> {
        let n = usize::try_from(self.i32()?).ok()?;
        let raw = self.take(n.checked_mul(2)?)?;
        let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        self.align();
        Some(String::from_utf16_lossy(&units))
    }
}

fn i32_at(p: &[u8], off: usize) -> Option<i32> {
    Some(i32::from_le_bytes(p.get(off..off + 4)?.try_into().ok()?))
}
fn i64_at(p: &[u8], off: usize) -> Option<i64> {
    Some(i64::from_le_bytes(p.get(off..off + 8)?.try_into().ok()?))
}

#[derive(Default)]
struct TabState {
    window: Option<i32>,
    index_in_window: Option<i32>,
    pinned: bool,
    selected: Option<i32>,
    last_active: Option<i64>,
    navs: BTreeMap<i32, (String, String)>, // nav index -> (url, title)
}

/// Parse one SNSS file into tabs (best effort: stops at the first malformed command).
pub fn parse(data: &[u8], browser: &str, profile: &str) -> Vec<BrowseTab> {
    if data.len() < 8 || &data[..4] != b"SNSS" {
        return Vec::new();
    }
    let mut tabs: HashMap<i32, TabState> = HashMap::new();
    let mut closed_tabs: HashSet<i32> = HashSet::new();
    let mut closed_windows: HashSet<i32> = HashSet::new();
    let mut pos = 8usize;
    while pos + 2 <= data.len() {
        let size = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if size == 0 || pos + size > data.len() {
            break;
        }
        let id = data[pos];
        let p = &data[pos + 1..pos + size];
        pos += size;
        match id {
            SET_TAB_WINDOW => {
                if let (Some(w), Some(t)) = (i32_at(p, 0), i32_at(p, 4)) {
                    tabs.entry(t).or_default().window = Some(w);
                }
            }
            SET_TAB_INDEX_IN_WINDOW => {
                if let (Some(t), Some(i)) = (i32_at(p, 0), i32_at(p, 4)) {
                    tabs.entry(t).or_default().index_in_window = Some(i);
                }
            }
            PRUNED_FROM_BACK => {
                if let (Some(t), Some(n)) = (i32_at(p, 0), i32_at(p, 4)) {
                    if let Some(ts) = tabs.get_mut(&t) {
                        ts.navs.retain(|&k, _| k < n);
                    }
                }
            }
            UPDATE_TAB_NAVIGATION => {
                // pickle: u32 payload size, i32 tab_id, i32 index, string url, string16 title
                let mut r = Rd { b: p, p: 4 };
                let parsed = (|| Some((r.i32()?, r.i32()?, r.string()?, r.string16().unwrap_or_default())))();
                if let Some((t, idx, url, title)) = parsed {
                    tabs.entry(t).or_default().navs.insert(idx, (url, title));
                }
            }
            SET_SELECTED_NAVIGATION_INDEX => {
                if let (Some(t), Some(i)) = (i32_at(p, 0), i32_at(p, 4)) {
                    tabs.entry(t).or_default().selected = Some(i);
                }
            }
            SET_PINNED_STATE => {
                if let (Some(t), Some(&b)) = (i32_at(p, 0), p.get(4)) {
                    tabs.entry(t).or_default().pinned = b != 0;
                }
            }
            TAB_CLOSED => {
                if let Some(t) = i32_at(p, 0) {
                    closed_tabs.insert(t);
                }
            }
            WINDOW_CLOSED => {
                if let Some(w) = i32_at(p, 0) {
                    closed_windows.insert(w);
                }
            }
            LAST_ACTIVE_TIME => {
                if let (Some(t), Some(us)) = (i32_at(p, 0), i64_at(p, 8)) {
                    tabs.entry(t).or_default().last_active = Some(us / 1_000_000 - WINDOWS_EPOCH_OFFSET);
                }
            }
            _ => {}
        }
    }

    // window id -> tabs
    let mut by_window: BTreeMap<i32, Vec<(i32, i32, BrowseTab)>> = BTreeMap::new();
    for (tid, ts) in tabs {
        let Some(w) = ts.window else { continue };
        if closed_tabs.contains(&tid) || closed_windows.contains(&w) {
            continue;
        }
        let nav = ts
            .selected
            .and_then(|s| ts.navs.get(&s))
            .or_else(|| ts.navs.values().next_back());
        let Some((url, title)) = nav else { continue };
        if url.is_empty() {
            continue;
        }
        let tab = BrowseTab {
            browser: browser.into(),
            profile: profile.into(),
            window: 0,
            index: 0,
            title: title.clone(),
            url: url.clone(),
            pinned: ts.pinned,
            last_active_ts: ts.last_active,
        };
        by_window.entry(w).or_default().push((ts.index_in_window.unwrap_or(i32::MAX), tid, tab));
    }
    let mut out = Vec::new();
    for (wn, (_, mut v)) in by_window.into_iter().enumerate() {
        v.sort_by_key(|(i, t, _)| (*i, *t));
        for (n, (_, _, mut tab)) in v.into_iter().enumerate() {
            tab.window = wn as u32;
            tab.index = n as u32;
            out.push(tab);
        }
    }
    out
}

fn newest_session(dir: &Path) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let ts: u64 = name.strip_prefix("Session_")?.parse().ok()?;
            Some((ts, e.path()))
        })
        .max()
        .map(|(_, p)| p)
}

/// Read the newest `Session_*` of a profile's `Sessions/` dir. `Tabs_*` files hold the
/// tab-restore (recently closed) history with a different command set, so they are not open tabs and are ignored.
pub fn extract_sessions_dir(dir: &Path, browser: &str, profile: &str) -> Vec<BrowseTab> {
    let Some(path) = newest_session(dir) else { return Vec::new() };
    match std::fs::read(path) {
        Ok(data) => parse(&data, browser, profile),
        Err(_) => Vec::new(),
    }
}
