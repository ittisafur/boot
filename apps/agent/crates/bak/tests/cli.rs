//! The built `bak` binary against a stub restic (`BAK_RESTIC`) and stub helpers on PATH, under a cleared environment:
//! argv handling, the BAK_SH fallback and its guards, the remote lock outliving bak, shutdown-push / pending-bytes
//! branches and the browse hook gate. No real restic, network, state or tokens.
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const BAK: &str = env!("CARGO_BIN_EXE_bak");

const STUB: &str = r#"#!/bin/sh
D='@D@'
echo "$RESTIC_REPOSITORY|${RESTIC_FROM_REPOSITORY:-}|$*" >>"$D/calls.log"
sub=$1; [ "$sub" = --no-lock ] && sub=$2
tag=$(printf '%s\n' "$@" | sed -n '/^--tag$/{n;p;}')
case $sub in
snapshots)
  [ ! -f "$D/fail-snapshots" ] || { echo "Fatal: unable to open repository" >&2; exit 1; }
  case " $* " in *" --latest "*) f=$D/latest-$tag.json ;; *) f=$D/snaps-${tag:-all}.json ;; esac
  if [ -f "$f" ]; then cat "$f"; else echo '[]'; fi ;;
copy)
  if [ -f "$D/copy-slow" ]; then
    trap '' TERM   # ignored, also by the sleep below: a copy that takes its time to stop
    : >"$D/copying"; sleep 3; : >"$D/copy-done"
  fi
  if [ -f "$D/copy-fail" ] || [ -f "$D/copy-fail-once" ]; then
    rm -f "$D/copy-fail-once"
    if [ -f "$D/copy-err" ]; then cat "$D/copy-err" >&2; else echo "copy failed" >&2; fi
    exit 1
  fi ;;
check)
  # `check --read-data` reports the damage in check-out as many times as check-bad says, then is clean; the
  # structure check is always clean
  n=$(cat "$D/check-bad" 2>/dev/null || echo 0)
  case " $* " in *" --read-data "*) if [ "$n" -gt 0 ]; then echo $((n - 1)) >"$D/check-bad"; cat "$D/check-out"
    echo "Fatal: repository contains errors"; exit 1; fi ;; esac
  echo "no errors were found" ;;
find) echo '[]' ;;
list) [ ! -f "$D/blobs" ] || cat "$D/blobs" ;;
cat) printf '{"chunker_polynomial":"3da3358b4dc173"}\n' ;;
esac
exit 0
"#;

fn id(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

fn write_exe(p: &Path, body: &str) {
    std::fs::write(p, body).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn text(o: &Output) -> String {
    format!("rc={:?}\nstdout:\n{}\nstderr:\n{}", o.status.code(), String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

struct T {
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

impl T {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        for d in ["home", "tokens", "state", "local", "stub", "bin"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("pw"), "pw\n").unwrap();
        let t = T { _tmp: tmp, root };
        write_exe(&t.d("restic"), &STUB.replace("@D@", t.d("").to_str().unwrap().trim_end_matches('/')));
        t
    }
    fn p(&self, s: &str) -> PathBuf {
        self.root.join(s)
    }
    fn d(&self, s: &str) -> PathBuf {
        self.root.join("stub").join(s)
    }
    fn file(&self, name: &str, content: &str) {
        std::fs::write(self.d(name), content).unwrap();
    }
    fn state(&self, f: &str) -> String {
        std::fs::read_to_string(self.p("state").join(f)).unwrap_or_default()
    }
    fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.d("calls.log")).unwrap_or_default().lines().map(str::to_string).collect()
    }
    fn copies(&self) -> usize {
        self.calls().iter().filter(|l| l.contains("|copy ")).count()
    }
    /// snapshots: (id, tag, data_added_packed)
    fn snaps(&self, list: &[(&str, &str, u64)]) {
        let item = |(i, t, n): &(&str, &str, u64)| format!(r#"{{"id":"{i}","tags":["{t}"],"time":"2026-12-01T00:00:00Z","summary":{{"data_added_packed":{n}}}}}"#);
        self.file("snaps-all.json", &format!("[{}]", list.iter().map(item).collect::<Vec<_>>().join(",")));
        for (i, t, n) in list {
            let one = format!("[{}]", item(&(i, t, *n)));
            self.file(&format!("snaps-{t}.json"), &one);
            self.file(&format!("latest-{t}.json"), &one);
        }
    }
    fn cmd(&self) -> Command {
        let mut c = Command::new(BAK);
        c.env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", self.p("bin").display()))
            .env("HOME", self.p("home"))
            .env("BAK_ENV_FILE", "/dev/null")
            .env("BAK_TOKENS_DIR", self.p("tokens"))
            .env("BAK_STATE_DIR", self.p("state"))
            .env("BAK_LOCAL_REPO", self.p("local"))
            .env("BAK_REPOSITORY", self.p("remote"))
            .env("BAK_RESTIC", self.d("restic"))
            .env("RESTIC_PASSWORD_FILE", self.p("pw"))
            .env("BAK_BROWSE", "0")
            .env("BACKUP_PUSH_IN_VM", "1")
            .env("BAK_STATUS_IN_VM", "1")
            .env("BAK_PUSH_BACKOFF", "0")
            .env("BAK_VERIFY", "0");
        c
    }
}

impl T {
    /// `<local>/snapshots/<id>` written `age` seconds ago (what the verify gate compares with last-verify.ts).
    fn snap_file(&self, id: &str, age: u64) {
        let dir = self.p("local/snapshots");
        std::fs::create_dir_all(&dir).unwrap();
        let f = std::fs::File::create(dir.join(id)).unwrap();
        f.set_modified(std::time::SystemTime::now() - Duration::from_secs(age)).unwrap();
    }
    fn checks(&self) -> usize {
        self.calls().iter().filter(|l| l.contains("|check ")).count()
    }
    /// A `notify-send` on PATH that records its arguments.
    fn notify_stub(&self) -> PathBuf {
        let log = self.p("notify.log");
        write_exe(&self.p("bin/notify-send"), &format!("#!/bin/sh\necho \"$*\" >>'{}'\n", log.display()));
        log
    }
}

fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn flock_free(p: &Path) -> bool {
    Command::new("flock").arg("-n").arg(p).arg("true").status().unwrap().success()
}

// ---------- argv and the bash fallback ----------

#[test]
fn version_needs_no_config_and_never_reaches_bak_sh() {
    let t = T::new();
    let sh = t.p("bak-sh");
    write_exe(&sh, "#!/bin/sh\nexit 3\n");
    let want = format!("bak {}\n", env!("CARGO_PKG_VERSION"));
    for flag in ["--version", "-V"] {
        let o = t.cmd().env("BAK_SH", &sh).arg(flag).output().unwrap();
        assert_eq!(o.status.code(), Some(0), "{}", text(&o));
        assert_eq!(String::from_utf8_lossy(&o.stdout), want);
    }
    // with more arguments it is not the version query: bash handles it
    let o = t.cmd().env("BAK_SH", &sh).args(["--version", "x"]).output().unwrap();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
}

#[test]
fn non_utf8_args_reach_bak_sh_unchanged() {
    let t = T::new();
    let sh = t.p("bak-sh");
    write_exe(&sh, &format!("#!/bin/sh\nprintf '%s\\0' \"$@\" >'{}'\nexit 3\n", t.p("argv").display()));
    let weird = OsStr::from_bytes(b"caf\xe9-\xff");
    let o = t.cmd().env("BAK_SH", &sh).arg("snapshots").arg(weird).arg("x y").output().unwrap();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert_eq!(std::fs::read(t.p("argv")).unwrap(), b"snapshots\0caf\xe9-\xff\0x y\0");
    // a non-UTF-8 subcommand is never a ported one: bash gets it as-is
    let o = t.cmd().env("BAK_SH", &sh).arg(OsStr::from_bytes(b"push\xff")).output().unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert_eq!(std::fs::read(t.p("argv")).unwrap(), b"push\xff\0");
}

#[test]
fn bak_sh_must_be_absolute_and_not_this_binary() {
    let t = T::new();
    let o = t.cmd().env("BAK_SH", "bak-sh").arg("status").output().unwrap();
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("BAK_SH must be an absolute path") && err.contains("no bash fallback (BAK_SH) is set"), "{err}");
    // BAK_SH naming the Rust binary (also through a symlink) would loop: refused, exit 2
    let link = t.p("bak-link");
    std::os::unix::fs::symlink(BAK, &link).unwrap();
    for sh in [Path::new(BAK), link.as_path()] {
        let start = Instant::now();
        let o = t.cmd().env("BAK_SH", sh).arg("status").output().unwrap();
        assert_eq!(o.status.code(), Some(2), "{}", text(&o));
        assert!(String::from_utf8_lossy(&o.stderr).contains("is this bak binary itself"), "{}", text(&o));
        assert!(start.elapsed() < Duration::from_secs(5));
    }
    // a relative BAK_RESTIC is refused, not replaced by restic from PATH
    let o = t.cmd().env("BAK_RESTIC", "restic").arg("pending-bytes").output().unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(String::from_utf8_lossy(&o.stderr).contains("error: BAK_RESTIC must be an absolute path"), "{}", text(&o));
    assert!(t.calls().is_empty());
}

/// The dotfiles shim (`bin/.local/bin/bak`), when this checkout sits next to it; else skipped.
fn shim_source() -> Option<PathBuf> {
    let p = std::env::var_os("BAK_SHIM").map(PathBuf::from).or_else(|| {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("dotfiles/bin/.local/bin/bak"))
    })?;
    p.is_file().then_some(p)
}

#[test]
fn shim_never_execs_itself() {
    let Some(src) = shim_source() else {
        eprintln!("skip: dotfiles shim not found (set BAK_SHIM)");
        return;
    };
    let t = T::new();
    let dir = t.p("shimdir");
    std::fs::create_dir_all(&dir).unwrap();
    let shim = dir.join("bak");
    write_exe(&shim, &std::fs::read_to_string(src).unwrap());
    write_exe(&dir.join("bak-sh"), "#!/bin/sh\necho \"bash:$*:${BAK_SH_FALLBACK:-}\"\n");
    let run = |envs: &[(&str, &OsStr)]| {
        let mut c = Command::new(&shim);
        c.env_clear().env("PATH", "/usr/bin:/bin").env("HOME", t.p("home")).arg("status");
        for (k, v) in envs {
            c.env(k, v);
        }
        let start = Instant::now();
        let o = c.output().unwrap();
        assert!(start.elapsed() < Duration::from_secs(5), "looped");
        o
    };
    // BAK_SH pointing at the shim (directly or through a link), with and without BAK_SH_FALLBACK: bak-sh runs
    let link = t.p("bak-link");
    std::os::unix::fs::symlink(&shim, &link).unwrap();
    for sh in [shim.as_os_str(), link.as_os_str()] {
        for fb in ["1", ""] {
            let o = run(&[("BAK_SH", sh), ("BAK_SH_FALLBACK", OsStr::new(fb))]);
            assert_eq!(o.status.code(), Some(0), "{}", text(&o));
            assert!(String::from_utf8_lossy(&o.stdout).starts_with("bash:status:"), "{}", text(&o));
        }
    }
    // the Rust binary is used when present, and is told where the real bak-sh is
    let rs = t.p("rs");
    write_exe(&rs, "#!/bin/sh\necho \"rust:$*:$BAK_SH\"\n");
    let o = run(&[("BAK_SH", shim.as_os_str()), ("BAK_RS", rs.as_os_str())]);
    assert_eq!(String::from_utf8_lossy(&o.stdout), format!("rust:status:{}\n", dir.join("bak-sh").display()));
    // no bak-sh next to it: exit 2 with a message instead of a loop
    std::fs::remove_file(dir.join("bak-sh")).unwrap();
    let o = run(&[("BAK_SH", shim.as_os_str()), ("BAK_SH_FALLBACK", OsStr::new("1"))]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(String::from_utf8_lossy(&o.stderr).contains("BAK_SH points at this shim"));
}

// ---------- lock-remote outlives a killed bak while restic still writes ----------

#[test]
fn remote_lock_is_held_by_the_restic_copy_after_bak_dies() {
    if !Path::new("/usr/bin/flock").exists() {
        return;
    }
    let t = T::new();
    t.snaps(&[(&id('a'), "works", 10)]);
    t.file("copy-slow", "");
    let lock = t.p("state/lock-remote");
    let mut child = t.cmd().arg("push").stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
    let start = Instant::now();
    while !t.d("copying").exists() {
        assert!(start.elapsed() < Duration::from_secs(20), "copy never started");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!flock_free(&lock));
    // TERM is forwarded to restic, which ignores it for now: bak waits for it (no SIGKILL escalation)
    Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(child.try_wait().unwrap().is_none(), "bak waits for the copy to stop");
    // bak killed outright: the copy still holds lock-remote through the inherited descriptor
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(!t.d("copy-done").exists());
    assert!(!flock_free(&lock), "a second push must not start while the copy still writes");
    while !t.d("copy-done").exists() {
        assert!(start.elapsed() < Duration::from_secs(20), "copy never finished");
        std::thread::sleep(Duration::from_millis(50));
    }
    let t0 = Instant::now();
    while !flock_free(&lock) {
        assert!(t0.elapsed() < Duration::from_secs(5), "lock not released after the copy ended");
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ---------- pending-bytes / shutdown-push ----------

#[test]
fn pending_bytes_and_shutdown_push_branches() {
    let t = T::new();
    let (a, b) = (id('a'), id('b'));
    let defer = [("BAK_PUSH_DEFER_BYTES", "100")];
    let run = |args: &[&str]| t.cmd().envs(defer).args(args).output().unwrap();
    let log = || t.state("shutdown-push.log");

    // nothing pending
    t.snaps(&[(&a, "works", 500)]);
    std::fs::write(t.p("state/pushed.ids"), format!("{a}\n")).unwrap();
    let o = run(&["pending-bytes"]);
    assert_eq!(String::from_utf8_lossy(&o.stdout), "0\n", "{}", text(&o));
    let o = run(&["shutdown-push"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(log().contains("shutdown-push: nothing pending"), "{}", log());

    // over the defer limit: no push
    std::fs::write(t.p("state/pushed.ids"), "").unwrap();
    let o = run(&["pending-bytes"]);
    assert_eq!(String::from_utf8_lossy(&o.stdout), "500\n");
    let o = run(&["shutdown-push"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(log().contains("shutdown-push: deferring 500 bytes (limit 100)"), "{}", log());
    assert_eq!(t.copies(), 0);

    // listing failed: pending-bytes prints the limit (sync-shutdown compares it); shutdown-push never guesses
    t.file("fail-snapshots", "");
    let o = run(&["pending-bytes"]);
    assert_eq!((o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned()), (Some(0), "100\n".to_string()), "{}", text(&o));
    assert!(String::from_utf8_lossy(&o.stderr).contains("pending-bytes: local snapshot listing failed"));
    let o = run(&["shutdown-push"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(log().contains("shutdown-push: pending unknown, deferring"), "{}", log());
    assert_eq!(t.copies(), 0);
    std::fs::remove_file(t.d("fail-snapshots")).unwrap();

    // small enough: a bounded push runs, through this same binary
    t.snaps(&[(&a, "works", 500), (&b, "tabs", 40)]);
    std::fs::write(t.p("state/pushed.ids"), format!("{a}\n")).unwrap();
    let o = run(&["shutdown-push"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = log();
    assert!(l.contains("shutdown-push: 40 bytes pending, pushing (timeout 90s)") && l.contains("push: ok"), "{l}");
    assert!(l.contains("shutdown-push: done (full log: "), "{l}");
    assert_eq!(t.copies(), 2);
    assert!(t.state("pushed.ids").contains(&b));

    // a failing push is logged and ignored
    std::fs::write(t.p("state/pushed.ids"), "").unwrap();
    t.snaps(&[(&b, "tabs", 40)]);
    t.file("copy-fail", "");
    let o = t.cmd().envs(defer).env("BAK_PUSH_RETRIES", "1").arg("shutdown-push").output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(log().contains("shutdown-push: push finished with non-zero (ignored)"), "{}", log());
}

// ---------- the browse hook gate ----------

#[test]
fn browse_hook_runs_only_after_a_push_that_moved_last_push() {
    let t = T::new();
    let marks = t.p("hook.log");
    write_exe(&t.p("bin/boot-agent"), &format!("#!/bin/sh\necho \"agent $*\" >>'{}'\nexit 5\n", marks.display()));
    write_exe(&t.p("bin/boot-history-push"), &format!("#!/bin/sh\necho history >>'{}'\nexit 0\n", marks.display()));
    let hook_runs = || std::fs::read_to_string(&marks).unwrap_or_default();
    let push = |extra: &[(&str, &str)]| t.cmd().env("BAK_BROWSE", "1").envs(extra.iter().copied()).arg("push").output().unwrap();
    t.snaps(&[(&id('a'), "works", 10)]);

    // rc 1 (copy failed): no hook
    t.file("copy-fail", "");
    let o = push(&[("BAK_PUSH_RETRIES", "1")]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert_eq!(hook_runs(), "");

    // rc 0 without a new last-push.ts (offline): no hook
    std::fs::remove_file(t.d("copy-fail")).unwrap();
    let o = push(&[("BAK_REPOSITORY", "rest:http://127.0.0.1:1/"), ("BAK_CONNECT_TIMEOUT", "1")]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("push: offline, will retry"));
    assert_eq!(hook_runs(), "");

    // rc 0 and last-push.ts moved: both hooks run, and boot-agent's rc 5 does not change bak's
    let o = push(&[]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(hook_runs(), "agent browse-push\nhistory\n");
    let bl = t.state("browse-push.log");
    assert!(bl.contains(" browse-push\n") && bl.contains("== rc=5\n"), "{bl}");
    assert!(!t.p("state/browse-last.ts").exists(), "stamped only when browse-push succeeded");
    assert!(t.state("history-browse-push.log").contains("== rc=0\n"));

    // BAK_BROWSE=0: never
    std::fs::remove_file(t.p("state/last-push.ts")).unwrap();
    let o = t.cmd().arg("push").output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(hook_runs(), "agent browse-push\nhistory\n");
}

// ---------- damaged local data, the verify gate, heal ----------

const CIPHERTEXT: &str = "Fatal: decrypting blob <data/e773884a> from pack 53f5fe71: ciphertext verification failed\n";

#[test]
fn damaged_data_is_not_retried() {
    let t = T::new();
    t.snaps(&[(&id('a'), "works", 10)]);
    t.file("copy-fail", "");
    t.file("copy-err", CIPHERTEXT);
    let start = Instant::now();
    let o = t.cmd().env("BAK_PUSH_BACKOFF", "30").env("BAK_HEAL", "0").arg("push").output().unwrap();
    assert!(start.elapsed() < Duration::from_secs(20), "backed off: {}", text(&o));
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert_eq!(t.copies(), 1, "{}", text(&o));
    let err = String::from_utf8_lossy(&o.stderr);
    // restic's own line is passed on, then the verdict
    assert!(err.contains(CIPHERTEXT), "{err}");
    assert!(
        err.contains("warn: push works: local data is damaged (Fatal: decrypting blob <data/e773884a> from pack 53f5fe71: ciphertext verification failed); not retrying"),
        "{err}"
    );
    assert!(!err.contains("retrying in"), "{err}");
    assert_eq!(t.state("pushed.ids"), "");
    assert!(!t.p("state/last-push.ts").exists());
}

#[test]
fn heal_disabled_notifies_critically_at_most_every_6h() {
    let t = T::new();
    let log = t.notify_stub();
    t.snaps(&[(&id('a'), "works", 10), (&id('b'), "tabs", 10)]);
    t.file("copy-fail-once", ""); // tabs goes first and hits the damage; works copies fine
    t.file("copy-err", CIPHERTEXT);
    let o = t.cmd().env("BAK_HEAL", "0").arg("push").output().unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(String::from_utf8_lossy(&o.stderr).contains("damaged local data is not repaired (BAK_HEAL=0); run: bak heal"), "{}", text(&o));
    assert!(!t.calls().iter().any(|l| l.contains("|repair ")));
    assert_eq!(t.copies(), 2);
    assert_eq!(t.state("pushed.ids"), format!("{}\n", id('a')));
    let notes = std::fs::read_to_string(&log).unwrap();
    assert!(notes.starts_with("-u critical bak: tabs backup data is damaged Not copied to R2"), "{notes}");
    assert!(notes.contains("bak heal"), "{notes}");
    assert!(t.p("state/corrupt-alert.ts").exists());
    // damaged again within 6 h: no second notification
    t.file("copy-fail-once", "");
    let o = t.cmd().env("BAK_HEAL", "0").arg("push").output().unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 1);
    // a clean push resets the throttle, like push-alert.ts
    let o = t.cmd().env("BAK_HEAL", "0").arg("push").output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(!t.p("state/corrupt-alert.ts").exists());
}

/// `check --read-data` output for one damaged blob (restic 0.20 form, as verify parses it).
fn damage(t: &T, times: u32) {
    let (p, b) = (id('d'), id('e'));
    t.file("check-out", &format!("pack {p} contains 1 errors: [blob {b}: decrypting blob {b} from pack {p} failed: ciphertext verification failed]\n"));
    t.file("check-bad", &times.to_string());
    t.file("blobs", &format!("data {b}\n")); // in the index after the repair: healed, nothing lost
}

#[test]
fn verify_gate_runs_check_only_when_due_and_holds_unverified_tags() {
    let t = T::new();
    let (a, b) = (id('a'), id('b'));
    let push = || t.cmd().env("BAK_VERIFY", "1").env("BAK_HEAL", "0").arg("push").output().unwrap();
    let stamp = |age: u64| std::fs::write(t.p("state/last-verify.ts"), format!("{}\n", now_s() - age)).unwrap();

    // verified a minute ago, the snapshot is older: no check, copied
    t.snaps(&[(&a, "works", 10)]);
    t.snap_file(&a, 600);
    stamp(60);
    let o = push();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!((t.checks(), t.copies()), (0, 1), "{}", text(&o));

    // a new snapshot within the interval: it waits (rc 0, no check, no copy)
    std::fs::write(t.p("state/pushed.ids"), format!("{a}\n")).unwrap();
    t.snaps(&[(&a, "works", 10), (&b, "works", 10)]);
    t.file("latest-works.json", &format!(r#"[{{"id":"{b}","tags":["works"],"time":"2026-12-01T00:00:00Z"}}]"#));
    t.snap_file(&b, 5);
    stamp(60);
    std::fs::write(t.p("state/last-push.ts"), "1000\n").unwrap();
    let o = push();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("push works: waiting for verification"), "{}", text(&o));
    assert_eq!((t.checks(), t.copies()), (0, 1), "{}", text(&o));
    assert_eq!(t.state("pushed.ids"), format!("{a}\n"));
    // a waiting tag is not a successful push: last-push.ts stays, so the 24 h push alert can still fire
    assert!(String::from_utf8_lossy(&o.stdout).contains("push: ok, 1 tag(s) waiting for verification"), "{}", text(&o));
    assert_eq!(t.state("last-push.ts"), "1000\n");

    // the same snapshot once the last verify is older than the interval: check runs, then the copy
    stamp(7200);
    let o = push();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!((t.checks(), t.copies()), (1, 2), "{}", text(&o));
    let check = t.calls().into_iter().find(|l| l.contains("|check ")).unwrap();
    assert!(check.starts_with(&format!("{}||check ", t.p("local").display())) && check.contains("--read-data"), "{check}");
    assert!(t.state("pushed.ids").contains(&b));
    let ts: u64 = t.state("last-verify.ts").trim().parse().unwrap();
    assert!(now_s() - ts < 60, "stamped by the clean verify");

    // nothing new: no check, even when the interval has passed
    stamp(7200);
    let o = push();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(t.checks(), 1);

    // BAK_VERIFY=0 never checks; never verified and something new: check right away
    std::fs::remove_file(t.p("state/last-verify.ts")).unwrap();
    std::fs::write(t.p("state/pushed.ids"), "").unwrap();
    let o = t.cmd().arg("push").output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(t.checks(), 1);
    std::fs::write(t.p("state/pushed.ids"), "").unwrap();
    let o = push();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(t.checks(), 2);
}

#[test]
fn damage_found_by_verify_is_healed_before_anything_is_copied() {
    let t = T::new();
    let log = t.notify_stub();
    t.snaps(&[(&id('a'), "works", 10)]);
    t.snap_file(&id('a'), 600);
    // push's verify and heal's first verify see the damage; after `repair packs` it is gone
    damage(&t, 2);
    let o = t.cmd().env("BAK_VERIFY", "1").arg("push").output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("push: damaged local data, running heal") && out.contains("push: ok"), "{}", text(&o));
    let calls = t.calls();
    let at = |needle: &str| calls.iter().position(|l| l.contains(needle)).unwrap_or_else(|| panic!("no {needle}: {calls:#?}"));
    assert!(calls[at("|repair packs ")].ends_with(&id('d')));
    assert!(at("|repair packs ") < at("|copy "), "healed first, then copied: {calls:#?}");
    assert_eq!(t.copies(), 1);
    assert!(t.state("pushed.ids").contains(&id('a')));
    // heal's own notification only (nothing lost); no damage alert
    let notes = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(notes.contains("bak: healed damaged backup data") && !notes.contains("is damaged"), "{notes}");
    assert!(!t.p("state/corrupt-alert.ts").exists());
}

#[test]
fn damage_hit_by_the_copy_is_healed_and_the_tag_copied_again() {
    let t = T::new();
    t.notify_stub();
    t.snaps(&[(&id('a'), "works", 10)]);
    t.file("copy-fail-once", "");
    t.file("copy-err", CIPHERTEXT);
    damage(&t, 1);
    let o = t.cmd().env("BAK_PUSH_BACKOFF", "30").arg("push").output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let calls = t.calls();
    let copies: Vec<usize> = calls.iter().enumerate().filter(|(_, l)| l.contains("|copy ")).map(|(i, _)| i).collect();
    let repair = calls.iter().position(|l| l.contains("|repair packs ")).unwrap_or_else(|| panic!("{calls:#?}"));
    assert_eq!(copies.len(), 2, "{calls:#?}");
    assert!(copies[0] < repair && repair < copies[1], "{calls:#?}");
    assert!(t.state("pushed.ids").contains(&id('a')));
    assert!(t.p("state/last-push.ts").exists());
}

#[test]
fn damage_heal_cannot_fix_fails_the_tag_and_alerts_with_the_heal_log() {
    let t = T::new();
    let log = t.notify_stub();
    t.snaps(&[(&id('a'), "works", 10), (&id('b'), "tabs", 10)]);
    t.file("copy-fail", "");
    t.file("copy-err", CIPHERTEXT);
    damage(&t, 99);
    let o = t.cmd().env("BAK_PUSH_BACKOFF", "30").arg("push").output().unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    // both tags hit the damage; one heal for the run, so no copy after it
    assert_eq!(t.copies(), 2, "{}", text(&o));
    assert_eq!(t.calls().iter().filter(|l| l.contains("|repair packs ")).count(), 1);
    assert!(String::from_utf8_lossy(&o.stderr).contains("warn: push: heal could not repair the local repository"), "{}", text(&o));
    let notes = std::fs::read_to_string(&log).unwrap();
    let alert = notes.lines().find(|l| l.contains("backup data is damaged")).unwrap_or_else(|| panic!("{notes}"));
    assert!(alert.starts_with("-u critical bak: tabs, works backup data is damaged Not copied to R2"), "{alert}");
    assert!(alert.contains(&format!("Heal log: {}", t.p("state/heal-").display())), "{alert}");
    assert!(!t.p("state/last-push.ts").exists());
}

#[test]
fn verify_never_runs_while_a_backup_holds_its_tag_lock() {
    if !Path::new("/usr/bin/flock").exists() {
        return;
    }
    let t = T::new();
    t.snaps(&[(&id('a'), "works", 10)]);
    t.snap_file(&id('a'), 5);
    let lock = t.p("state/lock-media");
    std::fs::write(&lock, "").unwrap();
    // -o: only flock itself holds the lock, so killing it frees the lock (sleep does not inherit it)
    let mut holder = Command::new("flock").arg("-o").arg(&lock).args(["sleep", "30"]).spawn().unwrap();
    let start = Instant::now();
    while flock_free(&lock) {
        assert!(start.elapsed() < Duration::from_secs(10), "holder never locked");
        std::thread::sleep(Duration::from_millis(20));
    }
    let o = t.cmd().env("BAK_VERIFY", "1").arg("push").output().unwrap();
    let _ = holder.kill();
    let _ = holder.wait();
    // not verified, so not copied, but not a failure either: the next push verifies it
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("push: a backup is running, verification waits for the next push"), "{}", text(&o));
    assert!(out.contains("push works: waiting for verification"), "{}", text(&o));
    assert_eq!((t.checks(), t.copies()), (0, 0));
    let o = t.cmd().env("BAK_VERIFY", "1").arg("push").output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!((t.checks(), t.copies()), (1, 1), "{}", text(&o));
}
