//! Tab extraction: Chromium SNSS session files and Firefox recovery.jsonlz4.
//! Mirrors `BrowseTab` / `BrowseTabsDoc` in packages/api-types/src/index.ts (JSON is camelCase).
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub mod mozlz4;
pub mod profiles;
pub mod snss;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowseTab {
    pub browser: String,
    pub profile: String,
    pub window: u32,
    pub index: u32,
    pub title: String,
    pub url: String,
    pub pinned: bool,
    pub last_active_ts: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowseTabsDoc {
    pub version: u32,
    pub host: String,
    pub captured_ts: i64,
    pub tabs: Vec<BrowseTab>,
    /// browser-side profile names for the profiles in `tabs` (absent in older snapshots)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<profiles::ProfileInfo>,
}

/// Chromium-family roots relative to the stage dir, with the `browser` label.
const CHROMIUM_ROOTS: &[(&str, &str)] = &[
    (".config/google-chrome", "chrome"),
    (".config/chromium", "chromium"),
    (".config/BraveSoftware/Brave-Browser", "brave"),
    (".config/vivaldi", "vivaldi"),
    (".config/microsoft-edge", "edge"),
];
const FIREFOX_ROOTS: &[&str] = &[".mozilla/firefox", ".config/mozilla/firefox"];

fn subdirs(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut v: Vec<(String, PathBuf)> = match fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect(),
        Err(_) => Vec::new(),
    };
    v.sort();
    v
}

/// Extract every open tab from a `bak` tabs staging dir (`<state>/tabs-stage`, which mirrors each browser profile's
/// `Sessions/` dir for Chromium-family browsers and `sessionstore-backups/` for Firefox).
/// A corrupt or unreadable profile is skipped; it never fails the whole extraction.
pub fn extract_dir(stage: &Path) -> anyhow::Result<Vec<BrowseTab>> {
    let mut out: Vec<BrowseTab> = Vec::new();
    for (root, browser) in CHROMIUM_ROOTS {
        for (profile, pdir) in subdirs(&stage.join(root)) {
            let sessions = pdir.join("Sessions");
            if sessions.is_dir() {
                out.extend(snss::extract_sessions_dir(&sessions, browser, &profile));
            }
        }
    }
    for root in FIREFOX_ROOTS {
        for (profile, pdir) in subdirs(&stage.join(root)) {
            let backups = pdir.join("sessionstore-backups");
            if backups.is_dir() {
                out.extend(mozlz4::extract_backups_dir(&backups, &profile));
            }
        }
    }
    out.sort_by(|a, b| {
        (&a.browser, &a.profile, a.window, a.index).cmp(&(&b.browser, &b.profile, b.window, b.index))
    });
    Ok(out)
}

#[cfg(test)]
mod tests;
