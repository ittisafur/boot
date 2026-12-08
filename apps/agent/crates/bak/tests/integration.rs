//! End to end with the real restic (skipped when it is not installed): two filesystem repos in a temp dir, a temp
//! password, the built `bak` binary under a cleared environment (no real state, tokens, remote or boot-agent).
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BAK: &str = env!("CARGO_BIN_EXE_bak");

fn restic_path() -> Option<PathBuf> {
    ["/usr/bin/restic", "/usr/local/bin/restic", "/bin/restic"].iter().map(PathBuf::from).find(|p| p.is_file())
}

struct T {
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

impl T {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        for d in ["home", "tokens", "state", "data", "cache"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("tokens/.restic_password"), "integration-test-pw\n").unwrap();
        std::fs::write(root.join("data/a.txt"), "hello ".repeat(5000)).unwrap();
        T { _tmp: tmp, root }
    }
    fn p(&self, s: &str) -> PathBuf {
        self.root.join(s)
    }
    fn cmd(&self, prog: &Path) -> Command {
        let mut c = Command::new(prog);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.p("home"))
            .env("XDG_STATE_HOME", self.p("xdg"))
            .env("BAK_ENV_FILE", "/dev/null")
            .env("BAK_TOKENS_DIR", self.p("tokens"))
            .env("BAK_STATE_DIR", self.p("state"))
            .env("BAK_LOCAL_REPO", self.p("local"))
            .env("BAK_REPOSITORY", self.p("remote"))
            .env("RESTIC_CACHE_DIR", self.p("cache"))
            .env("BAK_BROWSE", "0")
            .env("BACKUP_PUSH_IN_VM", "1")
            .env("BAK_PUSH_BACKOFF", "0")
            // the verify gate runs the real `check --read-data` before every push that has something new
            .env("BAK_VERIFY_MIN_INTERVAL", "0");
        c
    }
    fn bak(&self, args: &[&str]) -> Output {
        self.cmd(Path::new(BAK)).args(args).output().unwrap()
    }
    fn restic(&self, repo: &str, args: &[&str]) -> Output {
        self.cmd(&restic_path().unwrap())
            .env("RESTIC_REPOSITORY", self.p(repo))
            .env("RESTIC_PASSWORD_FILE", self.p("tokens/.restic_password"))
            .args(args)
            .output()
            .unwrap()
    }
    fn snapshot_ids(&self, repo: &str) -> Vec<String> {
        let o = self.restic(repo, &["snapshots", "--json"]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        v.as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap().to_string()).collect()
    }
    fn backup(&self, tag: &str) -> String {
        let data = self.p("data");
        let o = self.restic("local", &["backup", "--host", "testhost", "--tag", tag, "--json", data.to_str().unwrap()]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let out = String::from_utf8_lossy(&o.stdout);
        let summary = out.lines().find(|l| l.contains("\"summary\"")).unwrap();
        let v: serde_json::Value = serde_json::from_str(summary).unwrap();
        v["snapshot_id"].as_str().unwrap().to_string()
    }
    fn state(&self, f: &str) -> String {
        std::fs::read_to_string(self.p("state").join(f)).unwrap_or_default()
    }
}

fn text(o: &Output) -> String {
    format!("rc={:?}\nstdout:\n{}\nstderr:\n{}", o.status.code(), String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn push_to_a_filesystem_remote_end_to_end() {
    if restic_path().is_none() {
        eprintln!("skip: restic not installed");
        return;
    }
    let t = T::new();
    assert!(t.restic("local", &["init"]).status.success());
    let first = t.backup("works");
    let second = t.backup("works");
    let tabs = t.backup("tabs");

    // nothing pushed yet: pending-bytes is the packed size of the three snapshots (> 0)
    let o = t.bak(&["pending-bytes"]);
    assert!(o.status.success(), "{}", text(&o));
    let pending: u64 = String::from_utf8_lossy(&o.stdout).trim().parse().expect("a number");
    assert!(pending > 0);

    // the remote does not exist yet: push initialises it with the local chunker params and copies each tag's latest
    let o = t.bak(&["push"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("initialising remote repository") && out.contains("push: ok"), "{}", text(&o));
    let mut remote = t.snapshot_ids("remote");
    remote.sort();
    let mut want = vec![second.clone(), tabs.clone()];
    want.sort();
    // restic copy gives the copy a new id; compare through the "original" field instead
    let o = t.restic("remote", &["snapshots", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let mut originals: Vec<String> =
        v.as_array().unwrap().iter().map(|s| s["original"].as_str().unwrap_or(s["id"].as_str().unwrap()).to_string()).collect();
    originals.sort();
    assert_eq!(originals, want, "only the latest of each tag is copied");
    assert_eq!(remote.len(), 2);
    // the earlier works snapshot is superseded: marked pushed without being copied
    let mut all = [first, second, tabs];
    all.sort();
    assert_eq!(t.state("pushed.ids"), all.iter().map(|i| format!("{i}\n")).collect::<String>());
    for f in ["last-push.ts", "push-first-attempt.ts", "push-last-attempt.ts"] {
        assert!(t.state(f).trim().parse::<i64>().is_ok(), "{f}");
    }
    let poly = |repo: &str| String::from_utf8_lossy(&t.restic(repo, &["cat", "config"]).stdout).into_owned();
    let pl: serde_json::Value = serde_json::from_str(&poly("local")).unwrap();
    let pr: serde_json::Value = serde_json::from_str(&poly("remote")).unwrap();
    assert_eq!(pl["chunker_polynomial"], pr["chunker_polynomial"]);

    // second push: a no-op on the remote
    let o = t.bak(&["push"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(t.snapshot_ids("remote").len(), 2);

    let o = t.bak(&["pending-bytes"]);
    assert_eq!(String::from_utf8_lossy(&o.stdout), "0\n", "{}", text(&o));

    // shutdown-push with nothing pending only logs
    let o = t.bak(&["shutdown-push"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(t.state("shutdown-push.log").contains("shutdown-push: nothing pending"));

    // a new snapshot: shutdown-push pushes it (bounded), through the same binary
    t.backup("learnings");
    let o = t.bak(&["shutdown-push"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let log = t.state("shutdown-push.log");
    assert!(log.contains("bytes pending, pushing (timeout 90s)") && log.contains("push: ok"), "{log}");
    assert_eq!(t.snapshot_ids("remote").len(), 3);

    // dry-run report: the JSON contract, read from the state files only
    let o = t.bak(&["report", "--dry-run"]);
    assert!(o.status.success(), "{}", text(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["client"], "bak/3");
    assert_eq!(v["lastPushTs"].as_u64().unwrap().to_string(), t.state("last-push.ts").trim());
    assert_eq!(v["sets"].as_object().unwrap().len(), 9);

    // the report without ~/.tokens/.boot is silent (and reads nothing else)
    std::fs::remove_file(t.p("state/tag-sizes.json")).ok();
    let o = t.bak(&["report"]);
    assert!(o.status.success() && o.stderr.is_empty(), "{}", text(&o));
}

#[test]
fn chunker_mismatch_refuses_and_override_continues() {
    if restic_path().is_none() {
        return;
    }
    let t = T::new();
    assert!(t.restic("local", &["init"]).status.success());
    assert!(t.restic("remote", &["init"]).status.success()); // independent init: a different polynomial
    t.backup("works");
    let o = t.bak(&["push"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(String::from_utf8_lossy(&o.stderr).contains("push REFUSED"));
    assert!(t.snapshot_ids("remote").is_empty());
    let o = t.cmd(Path::new(BAK)).env("BAK_PUSH_ALLOW_REUPLOAD", "1").arg("push").output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(String::from_utf8_lossy(&o.stderr).contains("BAK_PUSH_ALLOW_REUPLOAD=1 set, continuing"));
    assert_eq!(t.snapshot_ids("remote").len(), 1);
}

#[test]
fn push_in_a_vm_is_refused_with_rc1() {
    let t = T::new();
    let stub = t.p("stub");
    std::fs::create_dir_all(&stub).unwrap();
    std::fs::write(stub.join("systemd-detect-virt"), "#!/bin/sh\nexit 0\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(stub.join("systemd-detect-virt"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let o = t
        .cmd(Path::new(BAK))
        .env_remove("BACKUP_PUSH_IN_VM")
        .env("PATH", format!("{}:/usr/bin:/bin", stub.display()))
        .arg("push")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(String::from_utf8_lossy(&o.stderr).contains("push: REFUSED: this is a virtual machine"));
}

#[test]
fn unported_commands_go_to_bak_sh_or_fail_with_2() {
    let t = T::new();
    let o = t.bak(&["status"]);
    assert_eq!(o.status.code(), Some(2));
    assert_eq!(String::from_utf8_lossy(&o.stderr), "bak: status is not ported yet and no bash fallback (BAK_SH) is set\n");
    let o = t.bak(&[]);
    assert_eq!(String::from_utf8_lossy(&o.stderr), "bak: help is not ported yet and no bash fallback (BAK_SH) is set\n");

    let sh = t.p("bak-sh");
    std::fs::write(&sh, "#!/bin/sh\necho \"args=$* fallback=$BAK_SH_FALLBACK\"\nexit 7\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let o = t.cmd(Path::new(BAK)).env("BAK_SH", &sh).args(["snapshots", "--remote"]).output().unwrap();
    assert_eq!(o.status.code(), Some(7));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "args=snapshots --remote fallback=1\n");
    // already a fallback: never loop
    let o = t.cmd(Path::new(BAK)).env("BAK_SH", &sh).env("BAK_SH_FALLBACK", "1").arg("status").output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    // BAK_SH may come from the env file
    std::fs::write(t.p("bak.env"), format!("BAK_SH=\"{}\"\n", sh.display())).unwrap();
    let o = t.cmd(Path::new(BAK)).env("BAK_ENV_FILE", t.p("bak.env")).arg("status").output().unwrap();
    assert_eq!(o.status.code(), Some(7));
}

#[test]
fn held_lock_exits_0() {
    let t = T::new();
    std::fs::create_dir_all(t.p("local")).unwrap();
    std::fs::create_dir_all(t.p("state")).unwrap();
    // flock(1) holds lock-remote like a running bash push
    if !Path::new("/usr/bin/flock").exists() {
        return;
    }
    let mut holder = Command::new("/usr/bin/flock").arg(t.p("state/lock-remote")).args(["sleep", "30"]).spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    // a stub restic that fails if ever called
    let r = t.p("restic-must-not-run");
    std::fs::write(&r, "#!/bin/sh\necho called >>\"$0.log\"\nexit 1\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&r, std::fs::Permissions::from_mode(0o755)).unwrap();
    let o = t.cmd(Path::new(BAK)).env("BAK_RESTIC", &r).env("RESTIC_PASSWORD_FILE", t.p("tokens/.restic_password")).arg("push").output().unwrap();
    let _ = holder.kill();
    let _ = holder.wait();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("push: another push/maintenance is running"));
    assert!(!t.p("restic-must-not-run.log").exists());
}

#[test]
fn sigterm_is_forwarded_to_restic_and_exits_143() {
    let t = T::new();
    std::fs::create_dir_all(t.p("local")).unwrap();
    let d = t.p("stub");
    std::fs::create_dir_all(&d).unwrap();
    let id: String = std::iter::repeat_n('a', 64).collect();
    let stub = format!(
        r#"#!/bin/sh
sub=$1; [ "$sub" = --no-lock ] && sub=$2
case $sub in
snapshots) case " $* " in *" --tag works "*) echo '[{{"id":"{id}","tags":["works"]}}]' ;; *) echo '[]' ;; esac ;;
cat) echo '{{"chunker_polynomial":"1"}}' ;;
copy) trap 'echo got-term >"{d}/term"; exit 143' TERM; : >"{d}/copying"; sleep 30 2>/dev/null & wait; exit 0 ;;
esac
exit 0
"#,
        d = d.display()
    );
    std::fs::write(d.join("restic"), stub).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(d.join("restic"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut child = t
        .cmd(Path::new(BAK))
        .env("BAK_RESTIC", d.join("restic"))
        .env("RESTIC_PASSWORD_FILE", t.p("tokens/.restic_password"))
        .env("BAK_VERIFY", "0") // the stub has no snapshot files: the gate would hold the copy
        .arg("push")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    while !d.join("copying").exists() {
        assert!(start.elapsed() < std::time::Duration::from_secs(20), "copy never started");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
    let st = child.wait().unwrap();
    assert_eq!(st.code(), Some(143));
    assert!(start.elapsed() < std::time::Duration::from_secs(20));
    assert_eq!(std::fs::read_to_string(d.join("term")).unwrap_or_default(), "got-term\n");
    assert!(!t.p("state/last-push.ts").exists());
}
