//! `bak report [--dry-run]` (bash `cmd_report` / `status_json`): the SyncReport POSTed to the boot worker. Best effort:
//! one warn line when it is not delivered, silent without a token, skipped in a VM unless BAK_STATUS_IN_VM=1.
use crate::ctx::{now, warn, Ctx};
use anyhow::{bail, Result};
use boot_core::config::{ALL_TAGS, STATUS_ORIGIN};
use boot_core::proc::{Io, Run};
use boot_core::sync::{OrderedMap, RemoteStatus, SyncReport, SyncSetStatus};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CLIENT: &str = "bak/3";

/// `cmd_report`: returns the exit code, 0 on every failure (best effort). Err = `die`, only for a usage error.
pub fn cmd_report(ctx: &mut Ctx, args: &[String]) -> Result<i32> {
    let dry = args.first().map(String::as_str) == Some("--dry-run");
    if !args.is_empty() && !dry {
        bail!("usage: bak report [--dry-run]");
    }
    if dry {
        println!("{}", serde_json::to_string(&status_json(ctx))?);
        return Ok(0);
    }
    if !ctx.cfg.status_in_vm && ctx.in_vm() {
        return Ok(0);
    }
    let tok = ctx.cfg.tok("boot");
    if tok.is_empty() {
        return Ok(0);
    }
    let Some(path) = status_path(&ctx.cfg.status_url) else {
        warn(&format!("status report skipped: BAK_STATUS_URL must be {STATUS_ORIGIN}{STATUS_PATH}"));
        return Ok(0);
    };
    send(ctx, STATUS_ORIGIN, false, &tok, path);
    Ok(0)
}

/// Builds and POSTs the report to `origin` + `path`; one warn line unless the answer is 200. Returns the HTTP code
/// ("000" when nothing came back). `allow_override` lets tests use a local server; production passes the pinned
/// origin with false, so the bearer can only go there.
pub fn send(ctx: &mut Ctx, origin: &str, allow_override: bool, tok: &str, path: &str) -> String {
    let env = &ctx.cfg.env;
    let has_pw = env.get("RESTIC_PASSWORD_FILE").is_some()
        || env.get("RESTIC_PASSWORD").is_some()
        || std::fs::File::open(ctx.cfg.tokens_dir.join(".restic_password")).is_ok();
    if has_pw {
        // best effort: without restic the report still goes out with the cached sizes
        match ctx.setup_password() {
            Ok(()) => crate::tagcache::refresh(ctx, Duration::from_secs(6)),
            Err(e) => warn(&format!("status report: snapshot sizes not refreshed ({e:#})")),
        }
    }
    let body = status_json(ctx);
    let code = boot_core::http::HttpClient::with_timeout(origin, tok, allow_override, Duration::from_secs(10))
        .and_then(|c| c.post_json_once(path, &body))
        .map(|c| c.to_string())
        .unwrap_or_else(|_| "000".to_string());
    if code != "200" {
        warn(&format!("status report not delivered (HTTP {code})"));
    }
    code
}

pub const STATUS_PATH: &str = "/sync/status";

/// BAK_STATUS_URL may only name the one endpoint the bearer is meant for: exactly `https://boot.ittisafur.com/sync/status`
/// (stricter than bash's `case $url in "$STATUS_ORIGIN"/*`, which allowed any path such as /otp-unlock).
pub fn status_path(url: &str) -> Option<&'static str> {
    (url.strip_prefix(STATUS_ORIGIN) == Some(STATUS_PATH)).then_some(STATUS_PATH)
}

/// bash `json_num`: the state file as an integer when it is all digits, else null.
fn json_num(ctx: &Ctx, name: &str) -> Option<u64> {
    let v = ctx.stamp(name);
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

/// bash `json_str` turned newlines, CRs and tabs into spaces (serde escapes everything else).
fn clean(s: &str) -> String {
    s.replace(['\n', '\r', '\t'], " ")
}

pub fn status_json(ctx: &Ctx) -> SyncReport {
    let cache = crate::tagcache::get(ctx);
    let mut sets = OrderedMap::default();
    for t in ALL_TAGS {
        let (snapshots, size_bytes) = cache.get(t).copied().unwrap_or((None, None));
        sets.insert(
            t,
            SyncSetStatus {
                last_run_ts: json_num(ctx, &format!("last-{t}.ts")),
                last_rc: json_num(ctx, &format!("last-{t}.rc")).and_then(|v| i64::try_from(v).ok()),
                snapshots,
                size_bytes,
            },
        );
    }
    let repos = git_scan_cached(ctx, ctx.cfg.git_scan_ttl, Duration::from_secs(10))
        .and_then(|f| std::fs::read_to_string(f).ok())
        .map(|tsv| unpushed_repos(&tsv, &ctx.cfg.home.to_string_lossy()))
        .unwrap_or_default();
    SyncReport {
        host: clean(&ctx.cfg.host),
        at: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        last_push_ts: json_num(ctx, "last-push.ts"),
        sets,
        unpushed_repos: Some(repos),
        remote: remote_status(ctx),
        client: Some(CLIENT.to_string()),
    }
}

/// `remote-size` "ts bytes objects src" -> RemoteStatus when ts and bytes are both all digits.
fn remote_status(ctx: &Ctx) -> Option<RemoteStatus> {
    let s = std::fs::read_to_string(ctx.state("remote-size")).ok()?;
    let mut f = s.lines().next()?.split_whitespace();
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit());
    let (rt, rb) = (f.next().filter(|x| digits(x))?, f.next().filter(|x| digits(x))?);
    Some(RemoteStatus { stored_bytes: rb.parse().ok()?, budget_bytes: ctx.cfg.remote_budget, measured_ts: rt.parse().ok()? })
}

/// `git_scan_cached max_age timeout`: the TSV cache path; rescans through `$BAK_SH git-scan` when stale.
pub fn git_scan_cached(ctx: &Ctx, max_age: i64, timeout: Duration) -> Option<PathBuf> {
    let f = ctx.state("git-scan.tsv");
    let age = std::fs::metadata(&f)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|m| now() - m.as_secs() as i64)
        .unwrap_or(999_999_999);
    if age > max_age {
        if let Some(sh) = &ctx.cfg.bak_sh {
            let _ = std::fs::create_dir_all(&ctx.cfg.state_dir);
            let new = ctx.state("git-scan.tsv.new");
            if let Ok(out) = std::fs::File::create(&new) {
                let ok = git_scan_run(sh, out, timeout);
                if ok {
                    let _ = std::fs::rename(&new, &f);
                } else {
                    let _ = std::fs::remove_file(&new);
                }
            }
        }
    }
    std::fs::File::open(&f).is_ok().then_some(f)
}

/// `timeout <t> $BAK_SH git-scan >file 2>/dev/null` (BAK_SH_FALLBACK=1 so a shim cannot bounce back here).
fn git_scan_run(sh: &Path, out: std::fs::File, timeout: Duration) -> bool {
    Run::new(sh)
        .args(["git-scan"])
        .env("BAK_SH_FALLBACK", "1")
        .timeout(Some(timeout))
        .kill_after(Some(Duration::from_secs(1)))
        .io(Io::Inherit, Io::Null)
        .stdout_to(out)
        .run()
        .map(|o| o.ok())
        .unwrap_or(false)
}

/// bash `read` with IFS=tab into 4 vars: tabs are IFS whitespace (runs collapse, ends trimmed); the last var
/// takes the rest of the line.
fn read4(line: &str) -> [String; 4] {
    let mut out: [String; 4] = Default::default();
    let mut rest = line.trim_matches('\t');
    for (i, slot) in out.iter_mut().enumerate() {
        if i == 3 {
            *slot = rest.to_string();
            break;
        }
        match rest.split_once('\t') {
            Some((a, b)) => {
                *slot = a.to_string();
                rest = b.trim_start_matches('\t');
            }
            None => {
                *slot = rest.to_string();
                rest = "";
            }
        }
    }
    out
}

/// GNU `sort -n` key value: the leading number of the field (0 when none).
fn sort_n(field: &str) -> f64 {
    let f = field.trim_start();
    let end = f
        .char_indices()
        .take_while(|(i, c)| c.is_ascii_digit() || *c == '.' || (*i == 0 && *c == '-'))
        .map(|(i, c)| i + c.len_utf8())
        .last()
        .unwrap_or(0);
    f[..end].parse().unwrap_or(0.0)
}

/// `sort -t$'\t' -k3,3nr` then the first 20 repos with unpushed commits (col 3 > 0) or no remote (col 4 = 0),
/// relative to $HOME. Ties fall back to a byte-order whole-line comparison (sort uses the locale's collation).
pub fn unpushed_repos(tsv: &str, home: &str) -> Vec<String> {
    let mut lines: Vec<&str> = tsv.lines().collect();
    lines.sort_by(|a, b| {
        let k = |l: &str| sort_n(l.split('\t').nth(2).unwrap_or(""));
        k(b).partial_cmp(&k(a)).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.cmp(b))
    });
    let prefix = format!("{home}/");
    let mut out = Vec::new();
    for l in lines {
        if out.len() >= 20 {
            break;
        }
        let [c1, _c2, c3, c4] = read4(l);
        let unp = c3.trim().parse::<i64>().map(|n| n > 0).unwrap_or(false);
        if !unp && c4 != "0" {
            continue;
        }
        out.push(clean(c1.strip_prefix(&prefix).unwrap_or(&c1)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_url_must_stay_on_the_origin() {
        assert_eq!(status_path("https://boot.ittisafur.com/sync/status"), Some("/sync/status"));
        assert_eq!(status_path("https://boot.ittisafur.com/otp-unlock"), None);
        assert_eq!(status_path("https://boot.ittisafur.com/other"), None);
        assert_eq!(status_path("https://boot.ittisafur.com/sync/status/x"), None);
        assert_eq!(status_path("https://boot.ittisafur.com/sync/status?x=1"), None);
        assert_eq!(status_path("https://boot.ittisafur.com//sync/status"), None);
        assert_eq!(status_path("https://boot.ittisafur.com"), None);
        assert_eq!(status_path("https://boot.ittisafur.com.evil.com/x"), None);
        assert_eq!(status_path("https://boot.ittisafur.com@evil.com/x"), None);
        assert_eq!(status_path("http://boot.ittisafur.com/sync/status"), None);
    }

    #[test]
    fn unpushed_repos_like_bash() {
        let tsv = "/h/a\t0\t0\t1\n/h/b\t3\t2\t1\n/h/c\t0\t0\t0\n/elsewhere/d\t1\t5\t1\n/h/e\t0\tx\t1\n/h/f\t\t\t0\n";
        // "f\t\t\t0": tabs collapse in `read`, so c3 and c4 are empty and f is skipped (as in bash)
        assert_eq!(unpushed_repos(tsv, "/h"), vec!["/elsewhere/d", "b", "c"]);
        let many: String = (0..30).map(|i| format!("/h/r{i:02}\t0\t1\t1\n")).collect();
        let got = unpushed_repos(&many, "/h");
        assert_eq!(got.len(), 20);
        assert_eq!(got[0], "r00");
    }

    fn test_ctx(root: &Path, extra: &[(&str, &str)]) -> Ctx {
        let mut m: std::collections::HashMap<String, String> = [
            ("HOME", root.join("home")),
            ("BAK_STATE_DIR", root.join("state")),
            ("BAK_TOKENS_DIR", root.join("tokens")),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string_lossy().into_owned()))
        .collect();
        m.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        let cfg = boot_core::config::Config::new(boot_core::config::Env::from_map(m), || "box".into());
        let hooks = crate::ctx::Hooks {
            in_vm: Box::new(|| false),
            online: Box::new(|_, _| false),
            notify: Box::new(|_, _| panic!("no notifications in report tests")),
            sleep: Box::new(|_| {}),
        };
        Ctx::new(cfg, hooks)
    }

    /// The contract fixture, rebuilt from state files the way bash's status_json reads them.
    #[test]
    fn status_json_from_state_matches_fixture() {
        let tmp = tempfile::tempdir().unwrap();
        let st = tmp.path().join("state");
        std::fs::create_dir_all(&st).unwrap();
        let w = |n: &str, c: &str| std::fs::write(st.join(n), c).unwrap();
        let runs = [
            ("learnings", "1796634000", "0"),
            ("tabs", "1796632800", "0"),
            ("history", "1796612400", "0"),
            ("browsers", "1796545200", "0"),
            ("works", "1796607000", "0"),
            ("media", "1796609400", "1"),
            ("databases", "1796607600", "0"),
            ("downloads", "1796263200", "0"),
        ];
        for (t, ts, rc) in runs {
            w(&format!("last-{t}.ts"), &format!("{ts}\n"));
            w(&format!("last-{t}.rc"), &format!("{rc}\n"));
        }
        w("last-push.ts", "1796634902\n");
        w(
            "tag-sizes.json",
            r#"{"learnings": {"snapshots": 38, "sizeBytes": 412318720, "sizeTs": 1, "id": "aaaaaaaa"}, "tabs": {"snapshots": 31, "sizeBytes": 18874368}, "history": {"snapshots": 22, "sizeBytes": 10485760}, "browsers": {"snapshots": 5, "sizeBytes": 1288490188}, "works": {"snapshots": 27, "sizeBytes": 3865470566}, "media": {"snapshots": 13, "sizeBytes": 2147483648}, "databases": {"snapshots": 5, "sizeBytes": -1}, "downloads": {"snapshots": 4, "sizeBytes": 734003200}, "home": {"snapshots": true}, "stray": {"snapshots": 1}}"#,
        );
        let home = tmp.path().join("home");
        let h = home.display();
        w(
            "git-scan.tsv",
            &format!("{h}/Works/clean\t0\t0\t1\n{h}/dotfiles\t1\t2\t1\n{h}/Projects/scratch-notes\t4\t0\t0\n{h}/Works/LevantarLabs/boot\t0\t5\t1\n"),
        );
        w("remote-size", "1796634903 4831838208 1234 list\n");
        let ctx = test_ctx(tmp.path(), &[("BAK_HOST", "workstation-1")]);
        let mut got = serde_json::to_value(status_json(&ctx)).unwrap();
        let at = got["at"].as_str().unwrap().to_string();
        assert!(at.len() == 20 && at.ends_with('Z') && at.as_bytes()[10] == b'T', "{at}");
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../packages/api-types/fixtures/sync-report.json");
        let mut want: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        got["at"] = serde_json::Value::Null;
        want["at"] = serde_json::Value::Null;
        assert_eq!(got, want);
        // key order as bash prints it
        let s = serde_json::to_string(&status_json(&ctx)).unwrap();
        let order: Vec<usize> = ["\"host\"", "\"at\"", "\"lastPushTs\"", "\"sets\"", "\"unpushedRepos\"", "\"remote\"", "\"client\""]
            .iter()
            .map(|k| s.find(k).unwrap())
            .collect();
        assert!(order.windows(2).all(|p| p[0] < p[1]), "{s}");
    }

    #[test]
    fn status_json_with_empty_state() {
        let tmp = tempfile::tempdir().unwrap();
        let st = tmp.path().join("state");
        std::fs::create_dir_all(&st).unwrap();
        std::fs::write(st.join("last-works.ts"), "12x\n").unwrap();
        std::fs::write(st.join("remote-size"), "123 notanumber\n").unwrap();
        let ctx = test_ctx(tmp.path(), &[("BAK_HOST", "a\tb")]);
        let v = serde_json::to_value(status_json(&ctx)).unwrap();
        assert_eq!(v["host"], "a b");
        assert_eq!(v["lastPushTs"], serde_json::Value::Null);
        assert_eq!(v["sets"]["works"], serde_json::json!({"lastRunTs": null, "lastRc": null}));
        assert_eq!(v["unpushedRepos"], serde_json::json!([]));
        assert!(v.get("remote").is_none());
        assert_eq!(v["client"], "bak/3");
        assert_eq!(v["sets"].as_object().unwrap().len(), 9);
    }

    #[test]
    fn report_without_token_is_silent_and_dry_run_reads_no_token() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = test_ctx(tmp.path(), &[]);
        assert_eq!(cmd_report(&mut ctx, &[]).unwrap(), 0);
        assert!(cmd_report(&mut ctx, &["--bogus".to_string()]).is_err());
        assert_eq!(cmd_report(&mut ctx, &["--dry-run".to_string()]).unwrap(), 0);
        // a URL off the pinned origin is refused before anything is sent
        std::fs::create_dir_all(tmp.path().join("tokens")).unwrap();
        std::fs::write(tmp.path().join("tokens/.boot"), "secret\n").unwrap();
        let mut ctx = test_ctx(tmp.path(), &[("BAK_STATUS_URL", "https://evil.example/sync/status")]);
        assert_eq!(cmd_report(&mut ctx, &[]).unwrap(), 0);
    }

    /// One-shot local HTTP server: answers each connection with the next status line, records the raw requests.
    fn mock_server(responses: Vec<&'static str>) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let s2 = seen.clone();
        std::thread::spawn(move || {
            for (conn, status) in l.incoming().zip(responses) {
                let Ok(mut c) = conn else { break };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 8192];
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
                let _ = write!(c, "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            }
        });
        (base, seen)
    }

    #[test]
    fn report_post_200_carries_bearer_and_contract() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("state")).unwrap();
        std::fs::write(tmp.path().join("state/last-push.ts"), "1796634902\n").unwrap();
        let (base, seen) = mock_server(vec!["200 OK"]);
        let mut ctx = test_ctx(tmp.path(), &[("BAK_HOST", "pc1")]);
        assert_eq!(send(&mut ctx, &base, true, "tok-123", STATUS_PATH), "200");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let req = &seen[0];
        assert!(req.starts_with("POST /sync/status HTTP/1.1\r\n"), "{req}");
        assert!(req.to_lowercase().contains("\r\nauthorization: bearer tok-123\r\n"));
        let body: SyncReport = serde_json::from_str(&req[req.find("\r\n\r\n").unwrap() + 4..]).unwrap();
        assert_eq!((body.host.as_str(), body.last_push_ts, body.client.as_deref()), ("pc1", Some(1796634902), Some(CLIENT)));
    }

    #[test]
    fn report_post_non_200_is_reported_not_fatal() {
        let tmp = tempfile::tempdir().unwrap();
        let (base, seen) = mock_server(vec!["503 Service Unavailable", "401 Unauthorized"]);
        let mut ctx = test_ctx(tmp.path(), &[]);
        assert_eq!(send(&mut ctx, &base, true, "t", STATUS_PATH), "503");
        assert_eq!(seen.lock().unwrap().len(), 1, "one attempt, no retry");
        assert_eq!(send(&mut ctx, &base, true, "t", STATUS_PATH), "401");
        // nothing listening: 000
        let dead = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", l.local_addr().unwrap())
        };
        assert_eq!(send(&mut ctx, &dead, true, "t", STATUS_PATH), "000");
    }

    #[test]
    fn bearer_never_leaves_the_pinned_origin() {
        let tmp = tempfile::tempdir().unwrap();
        let (base, seen) = mock_server(vec!["200 OK"]);
        let mut ctx = test_ctx(tmp.path(), &[]);
        // without the test override the client refuses any origin but the pinned one: nothing is sent
        assert_eq!(send(&mut ctx, &base, false, "secret", STATUS_PATH), "000");
        std::thread::sleep(Duration::from_millis(100));
        assert!(seen.lock().unwrap().is_empty());
        assert!(status_path("https://boot.ittisafur.com/otp-unlock").is_none());
    }

    #[test]
    fn setup_failure_in_report_warns_and_still_sends() {
        let tmp = tempfile::tempdir().unwrap();
        let (base, seen) = mock_server(vec!["200 OK"]);
        // a password is configured but restic cannot be found: setup_password fails inside the report
        let mut ctx = test_ctx(tmp.path(), &[("RESTIC_PASSWORD", "pw"), ("BAK_RESTIC", "/nonexistent/restic")]);
        assert!(ctx.setup_password().is_err());
        assert_eq!(send(&mut ctx, &base, true, "t", STATUS_PATH), "200");
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn read4_tab_semantics() {
        assert_eq!(read4("a\tb\tc\td\te"), ["a", "b", "c", "d\te"].map(String::from));
        assert_eq!(read4("\ta\t\tb"), ["a", "b", "", ""].map(String::from));
    }
}
