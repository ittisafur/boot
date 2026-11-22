//! Human profile names: Chrome's own labels from `Local State` (profile.info_cache) and Firefox's profiles.ini.
//! Mirrors `BrowseProfile` in packages/api-types/src/index.ts. Only profiles that appear in the tab list are returned.
use super::{BrowseTab, CHROMIUM_ROOTS, FIREFOX_ROOTS};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileInfo {
    pub browser: String,
    /// profile directory name, same value as `BrowseTab.profile`
    pub profile: String,
    /// label as the browser shows it, e.g. "Ittisafur (example.org)"
    pub name: String,
    /// signed-in account (Chrome `user_name`), when there is one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

fn s<'a>(v: &'a serde_json::Value, k: &str) -> &'a str {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim()
}

/// Chrome shows "Given (name)" when the profile is signed in and its name differs from the given name.
fn chromium_label(info: &serde_json::Value) -> Option<(String, Option<String>)> {
    let name = s(info, "name");
    let given = s(info, "gaia_given_name");
    let label = if !given.is_empty() && given != name {
        if name.is_empty() { given.to_string() } else { format!("{given} ({name})") }
    } else if !name.is_empty() {
        name.to_string()
    } else {
        return None;
    };
    let user = s(info, "user_name");
    Some((label, (!user.is_empty()).then(|| user.to_string())))
}

fn firefox_names(ini: &str) -> Vec<(String, String)> {
    // [ProfileN] sections with Name= and Path=; Path may be "Profiles/abc.default" or an absolute path.
    let (mut out, mut name, mut path) = (Vec::new(), String::new(), String::new());
    let mut flush = |name: &mut String, path: &mut String| {
        if !name.is_empty() && !path.is_empty() {
            let dir = path.rsplit('/').next().unwrap_or("").to_string();
            out.push((dir, std::mem::take(name)));
        }
        name.clear();
        path.clear();
    };
    for line in ini.lines().map(str::trim) {
        if line.starts_with('[') {
            flush(&mut name, &mut path);
        } else if let Some(v) = line.strip_prefix("Name=") {
            name = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("Path=") {
            path = v.trim().to_string();
        }
    }
    flush(&mut name, &mut path);
    out
}

/// Resolve names for the (browser, profile) pairs present in `tabs`, reading browser config from `home`.
pub fn resolve(tabs: &[BrowseTab], home: &Path) -> Vec<ProfileInfo> {
    let wanted: BTreeSet<(&str, &str)> = tabs.iter().map(|t| (t.browser.as_str(), t.profile.as_str())).collect();
    let mut out = Vec::new();
    for (root, browser) in CHROMIUM_ROOTS {
        if !wanted.iter().any(|(b, _)| b == browser) {
            continue;
        }
        let Ok(text) = fs::read_to_string(home.join(root).join("Local State")) else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        let Some(cache) = v.pointer("/profile/info_cache").and_then(|c| c.as_object()) else { continue };
        for (dir, info) in cache {
            if !wanted.contains(&(*browser, dir.as_str())) {
                continue;
            }
            if let Some((name, user)) = chromium_label(info) {
                out.push(ProfileInfo { browser: (*browser).into(), profile: dir.clone(), name, user });
            }
        }
    }
    if wanted.iter().any(|(b, _)| *b == "firefox") {
        for root in FIREFOX_ROOTS {
            let Ok(ini) = fs::read_to_string(home.join(root).join("profiles.ini")) else { continue };
            for (dir, name) in firefox_names(&ini) {
                if wanted.contains(&("firefox", dir.as_str())) && !out.iter().any(|p| p.browser == "firefox" && p.profile == dir) {
                    out.push(ProfileInfo { browser: "firefox".into(), profile: dir, name, user: None });
                }
            }
        }
    }
    out.sort_by(|a, b| (&a.browser, &a.profile).cmp(&(&b.browser, &b.profile)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tab(browser: &str, profile: &str) -> BrowseTab {
        BrowseTab { browser: browser.into(), profile: profile.into(), window: 0, index: 0, title: "t".into(), url: "https://x.test/".into(), pinned: false, last_active_ts: None }
    }

    #[test]
    fn chrome_labels_match_what_chrome_shows() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".config/google-chrome");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("Local State"),
            r#"{"profile":{"info_cache":{
              "Default":{"name":"Ittisafur","gaia_given_name":"Ittisafur","user_name":"me@example.com"},
              "Profile 1":{"name":"example.org","gaia_given_name":"","user_name":""},
              "Profile 2":{"name":"example.org","gaia_given_name":"Ittisafur","user_name":"me@org.test"},
              "Profile 3":{"name":"example.org","gaia_given_name":"Support","user_name":"support@org.test"},
              "Profile 9":{"name":"not in tabs"}}}}"#,
        )
        .unwrap();
        let tabs = ["Default", "Profile 1", "Profile 2", "Profile 3"].map(|p| tab("chrome", p));
        let got = resolve(&tabs, home.path());
        let names: Vec<_> = got.iter().map(|p| (p.profile.as_str(), p.name.as_str(), p.user.as_deref())).collect();
        assert_eq!(
            names,
            vec![
                ("Default", "Ittisafur", Some("me@example.com")),
                ("Profile 1", "example.org", None),
                ("Profile 2", "Ittisafur (example.org)", Some("me@org.test")),
                ("Profile 3", "Support (example.org)", Some("support@org.test")),
            ]
        );
    }

    #[test]
    fn brave_and_firefox_and_missing_files() {
        let home = tempfile::tempdir().unwrap();
        let b = home.path().join(".config/BraveSoftware/Brave-Browser");
        fs::create_dir_all(&b).unwrap();
        fs::write(b.join("Local State"), r#"{"profile":{"info_cache":{"Default":{"name":"ACME"}}}}"#).unwrap();
        let ff = home.path().join(".mozilla/firefox");
        fs::create_dir_all(&ff).unwrap();
        fs::write(ff.join("profiles.ini"), "[General]\nStartWithLastProfile=1\n\n[Profile0]\nName=default-release\nIsRelative=1\nPath=abc123.default-release\n\n[Profile1]\nName=work\nPath=Profiles/zzz.work\n").unwrap();
        let tabs = vec![tab("brave", "Default"), tab("firefox", "abc123.default-release"), tab("firefox", "zzz.work"), tab("vivaldi", "Default")];
        let got = resolve(&tabs, home.path());
        let names: Vec<_> = got.iter().map(|p| format!("{}/{}={}", p.browser, p.profile, p.name)).collect();
        assert_eq!(names, vec!["brave/Default=ACME", "firefox/abc123.default-release=default-release", "firefox/zzz.work=work"]);
        // no config at all, or corrupt JSON: no names, no panic
        assert!(resolve(&tabs, Path::new("/nonexistent")).is_empty());
        fs::write(b.join("Local State"), "{not json").unwrap();
        assert!(resolve(&[tab("brave", "Default")], home.path()).is_empty());
    }
}
