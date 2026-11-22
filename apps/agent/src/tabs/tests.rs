use super::*;
use std::fs;
use std::path::Path;

fn cmd(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.extend_from_slice(&((payload.len() + 1) as u16).to_le_bytes());
    out.push(id);
    out.extend_from_slice(payload);
}
fn pad(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}
fn i32s(v: &[i32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}
fn nav(out: &mut Vec<u8>, tab: i32, idx: i32, url: &str, title: &str) {
    let mut body = Vec::new();
    body.extend(i32s(&[tab, idx, url.len() as i32]));
    body.extend_from_slice(url.as_bytes());
    pad(&mut body);
    let u16s: Vec<u16> = title.encode_utf16().collect();
    body.extend(i32s(&[u16s.len() as i32]));
    for u in u16s {
        body.extend_from_slice(&u.to_le_bytes());
    }
    pad(&mut body);
    body.extend(i32s(&[0, 0])); // trailing junk fields
    let mut payload = (body.len() as u32).to_le_bytes().to_vec();
    payload.extend(body);
    cmd(out, 6, &payload);
}
fn snss() -> Vec<u8> {
    let mut v = b"SNSS".to_vec();
    v.extend(3i32.to_le_bytes());
    v
}
fn place(out: &mut Vec<u8>, win: i32, tab: i32, idx: i32) {
    cmd(out, 0, &i32s(&[win, tab]));
    cmd(out, 2, &i32s(&[tab, idx]));
}
fn pin(out: &mut Vec<u8>, tab: i32) {
    let mut p = i32s(&[tab]);
    p.extend([1, 0, 0, 0]);
    cmd(out, 12, &p);
}
fn id_time(out: &mut Vec<u8>, id: u8, tab: i32, us: i64) {
    let mut p = i32s(&[tab, 0]);
    p.extend(us.to_le_bytes());
    cmd(out, id, &p);
}
fn write(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

#[test]
fn empty_dir_is_ok_empty() {
    let d = tempfile::tempdir().unwrap();
    assert!(extract_dir(d.path()).unwrap().is_empty());
    assert!(extract_dir(&d.path().join("missing")).unwrap().is_empty());
}

#[test]
fn chromium_multi_window_closed_pinned_selected_unicode() {
    let mut s = snss();
    // window 10: tabs 1 (idx 1), 2 (idx 0, pinned, unicode), 3 (closed)
    place(&mut s, 10, 1, 1);
    place(&mut s, 10, 2, 0);
    place(&mut s, 10, 3, 2);
    nav(&mut s, 1, 0, "https://a.test/old", "old");
    nav(&mut s, 1, 1, "https://a.test/new", "new");
    cmd(&mut s, 7, &i32s(&[1, 0])); // selected = first nav
    nav(&mut s, 2, 0, "https://b.test/", "Héllo 日本 🎉");
    pin(&mut s, 2);
    id_time(&mut s, 21, 2, (1_700_000_000 + 11_644_473_600) * 1_000_000);
    nav(&mut s, 3, 0, "https://gone.test/", "gone");
    id_time(&mut s, 16, 3, 0);
    // window 20: one tab with no selected index -> last nav; plus empty-url tab
    place(&mut s, 20, 4, 0);
    nav(&mut s, 4, 0, "https://c.test/1", "c1");
    nav(&mut s, 4, 1, "https://c.test/2", "c2");
    place(&mut s, 20, 5, 1);
    nav(&mut s, 5, 0, "", "blank");
    // window 30 closed
    place(&mut s, 30, 6, 0);
    nav(&mut s, 6, 0, "https://w.test/", "w");
    id_time(&mut s, 17, 30, 0);

    let d = tempfile::tempdir().unwrap();
    write(d.path(), ".config/google-chrome/Default/Sessions/Session_100", b"garbage");
    write(d.path(), ".config/google-chrome/Default/Sessions/Session_200", &s);
    let tabs = extract_dir(d.path()).unwrap();
    assert_eq!(tabs.len(), 3);
    assert_eq!(tabs[0].browser, "chrome");
    assert_eq!(tabs[0].profile, "Default");
    assert_eq!((tabs[0].window, tabs[0].index), (0, 0));
    assert_eq!(tabs[0].title, "Héllo 日本 🎉");
    assert!(tabs[0].pinned);
    assert_eq!(tabs[0].last_active_ts, Some(1_700_000_000));
    assert_eq!((tabs[1].window, tabs[1].index, tabs[1].url.as_str()), (0, 1, "https://a.test/old"));
    assert!(!tabs[1].pinned);
    assert_eq!((tabs[2].window, tabs[2].index, tabs[2].url.as_str()), (1, 0, "https://c.test/2"));
}

#[test]
fn newest_session_wins() {
    let mut a = snss();
    place(&mut a, 1, 1, 0);
    nav(&mut a, 1, 0, "https://new.test/", "n");
    let mut b = snss();
    place(&mut b, 1, 1, 0);
    nav(&mut b, 1, 0, "https://old.test/", "o");
    let d = tempfile::tempdir().unwrap();
    write(d.path(), ".config/chromium/P/Sessions/Session_9", &b);
    write(d.path(), ".config/chromium/P/Sessions/Session_10", &a);
    let tabs = extract_dir(d.path()).unwrap();
    assert_eq!(tabs.len(), 1);
    assert_eq!(tabs[0].url, "https://new.test/");
    assert_eq!(tabs[0].browser, "chromium");
}

#[test]
fn truncated_never_panics() {
    let mut s = snss();
    place(&mut s, 1, 1, 0);
    nav(&mut s, 1, 0, "https://t.test/", "t");
    for n in 0..s.len() {
        let _ = snss::parse(&s[..n], "chrome", "x");
    }
    // pre-truncation commands survive
    let cut = s.len() - 3;
    let tabs = snss::parse(&s[..cut], "chrome", "x");
    assert!(tabs.is_empty());
    // random-ish garbage
    let junk: Vec<u8> = (0..500u32).map(|i| (i * 31 % 251) as u8).collect();
    let mut g = b"SNSS\x03\0\0\0".to_vec();
    g.extend(junk);
    let _ = snss::parse(&g, "chrome", "x");
}

#[test]
fn firefox_round_trip() {
    let doc = serde_json::json!({
        "windows": [
            {"tabs": [
                {"index": 2, "pinned": true, "lastAccessed": 1700000000123i64,
                 "entries": [{"url": "https://f.test/1", "title": "one"}, {"url": "https://f.test/2", "title": "dos ñ"}]},
                {"entries": [{"url": "https://f.test/3", "title": "three"}]}
            ], "_closedTabs": [{"state": {"entries": [{"url": "https://closed.test/"}]}}]},
            {"tabs": [{"index": 1, "entries": [{"url": "https://f.test/4"}]}]}
        ],
        "_closedWindows": [{"tabs": [{"entries": [{"url": "https://cw.test/"}]}]}]
    });
    let d = tempfile::tempdir().unwrap();
    write(d.path(), ".mozilla/firefox/abc.default/sessionstore-backups/previous.jsonlz4",
        &mozlz4::encode(b"{\"windows\":[]}"));
    write(d.path(), ".mozilla/firefox/abc.default/sessionstore-backups/recovery.jsonlz4",
        &mozlz4::encode(doc.to_string().as_bytes()));
    let tabs = extract_dir(d.path()).unwrap();
    assert_eq!(tabs.len(), 3);
    assert_eq!(tabs[0].browser, "firefox");
    assert_eq!(tabs[0].profile, "abc.default");
    assert_eq!(tabs[0].url, "https://f.test/2");
    assert_eq!(tabs[0].title, "dos ñ");
    assert!(tabs[0].pinned);
    assert_eq!(tabs[0].last_active_ts, Some(1_700_000_000));
    assert_eq!((tabs[1].window, tabs[1].index), (0, 1));
    assert_eq!((tabs[2].window, tabs[2].index, tabs[2].title.as_str()), (1, 0, ""));
}

#[test]
fn bad_firefox_file_skipped() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), ".mozilla/firefox/x/sessionstore-backups/recovery.jsonlz4", b"mozLz40\0\xff\xff\xff\x7fjunk");
    assert!(extract_dir(d.path()).unwrap().is_empty());
}

#[test]
#[ignore]
fn real_stage_counts() {
    let home = std::env::var("HOME").unwrap();
    let p = std::path::PathBuf::from(home).join(".local/state/bak/tabs-stage");
    let tabs = extract_dir(&p).unwrap();
    let mut m = std::collections::BTreeMap::new();
    for t in &tabs {
        *m.entry((t.browser.clone(), t.profile.clone())).or_insert(0) += 1;
    }
    println!("total {}", tabs.len());
    for ((b, pr), n) in m {
        println!("COUNT {b} / {pr}: {n}");
    }
}
