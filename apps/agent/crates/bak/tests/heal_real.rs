//! `bak verify` / `bak heal` against a REAL restic and a scratch repository in a tempdir: a byte flipped in the middle
//! of the data pack (mode B, `ciphertext verification failed`) is found, healed from the source files, and restores
//! byte-for-byte; with the source gone it comes back from the remote's copy of the snapshot, and without that exactly
//! that file is reported lost and the repository checks clean again.
//! Skipped (with a note) when restic is not on PATH. No remote, no real state, tokens or notifications (a stub
//! `notify-send` first on PATH records them).
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BAK: &str = env!("CARGO_BIN_EXE_bak");
const HOST: &str = "healtest";

fn restic_on_path() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join("restic")).find(|p| p.is_file())
}

fn text(o: &Output) -> String {
    format!("rc={:?}\nstdout:\n{}\nstderr:\n{}", o.status.code(), String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// Deterministic incompressible bytes (xorshift), so the data pack is the big file's blob plus two tiny ones.
fn noise(n: usize, mut x: u64) -> Vec<u8> {
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

struct Repo {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    restic: PathBuf,
}

impl Repo {
    /// A local repo with one `works` snapshot of src/{big,small1,small2}.
    fn new(restic: PathBuf) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        for d in ["home", "state", "src", "bin"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let notify = root.join("bin/notify-send");
        std::fs::write(&notify, format!("#!/bin/sh\nprintf '%s|' \"$@\" >>'{}'\necho >>'{}'\n", root.join("notified").display(), root.join("notified").display())).unwrap();
        std::fs::set_permissions(&notify, std::fs::Permissions::from_mode(0o755)).unwrap();
        let r = Repo { _tmp: tmp, root, restic };
        std::fs::write(r.src("big"), noise(700_000, 0x9e37_79b9_7f4a_7c15)).unwrap();
        std::fs::write(r.src("small1"), b"one\n").unwrap();
        std::fs::write(r.src("small2"), b"two two\n").unwrap();
        r.ok(&["init"]);
        r.ok(&["backup", "--host", HOST, "--tag", "works", r.p("src").to_str().unwrap()]);
        r
    }
    fn p(&self, s: &str) -> PathBuf {
        self.root.join(s)
    }
    fn src(&self, f: &str) -> PathBuf {
        self.root.join("src").join(f)
    }
    fn env(&self, c: &mut Command) {
        c.env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", self.p("bin").display()))
            .env("HOME", self.p("home"))
            .env("RESTIC_PASSWORD", "heal-test-password");
    }
    fn restic(&self, args: &[&str]) -> Output {
        let mut c = Command::new(&self.restic);
        self.env(&mut c);
        c.env("RESTIC_REPOSITORY", self.p("local")).args(args).output().unwrap()
    }
    fn ok(&self, args: &[&str]) -> Output {
        let o = self.restic(args);
        assert!(o.status.success(), "restic {args:?}\n{}", text(&o));
        o
    }
    fn bak(&self, args: &[&str]) -> Output {
        self.bak_with(args, &[])
    }
    fn bak_with(&self, args: &[&str], extra: &[(&str, &Path)]) -> Output {
        let mut c = Command::new(BAK);
        self.env(&mut c);
        for (k, v) in extra {
            c.env(k, v);
        }
        c.env("BAK_ENV_FILE", "/dev/null")
            .env("BAK_TOKENS_DIR", self.p("tokens"))
            .env("BAK_STATE_DIR", self.p("state"))
            .env("BAK_LOCAL_REPO", self.p("local"))
            .env("BAK_RESTIC", &self.restic)
            .env("BAK_HOST", HOST)
            .env("BAK_HEAL_LOCK_WAIT", "2")
            .args(args)
            .output()
            .unwrap()
    }
    /// The biggest file under data/: the pack holding the file contents.
    fn data_pack(&self) -> PathBuf {
        let mut best: Option<(u64, PathBuf)> = None;
        for d in std::fs::read_dir(self.p("local/data")).unwrap() {
            for f in std::fs::read_dir(d.unwrap().path()).unwrap() {
                let f = f.unwrap();
                let n = f.metadata().unwrap().len();
                if best.as_ref().is_none_or(|(b, _)| n > *b) {
                    best = Some((n, f.path()));
                }
            }
        }
        best.unwrap().1
    }
    /// Flips one byte in the middle of the data pack (inside the big file's blob): its MAC no longer verifies.
    fn damage(&self) -> PathBuf {
        let p = self.data_pack();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut b = std::fs::read(&p).unwrap();
        let mid = b.len() / 2;
        b[mid] ^= 0xff;
        std::fs::write(&p, b).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        p
    }
    fn read_data_clean(&self) -> bool {
        self.restic(&["check", "--read-data"]).status.success()
    }
    /// Restores the latest `works` snapshot; returns where src/ landed.
    fn restore(&self) -> PathBuf {
        let target = self.p("restored");
        let _ = std::fs::remove_dir_all(&target);
        self.ok(&["restore", "latest", "--tag", "works", "--target", target.to_str().unwrap()]);
        target.join(self.p("src").strip_prefix("/").unwrap())
    }
    fn notified(&self) -> String {
        std::fs::read_to_string(self.p("notified")).unwrap_or_default()
    }
    fn heal_logs(&self) -> Vec<PathBuf> {
        std::fs::read_dir(self.p("state")).unwrap().map(|e| e.unwrap().path()).filter(|p| name(p).starts_with("heal-")).collect()
    }
}

fn name(p: &Path) -> String {
    p.file_name().unwrap().to_string_lossy().into_owned()
}

fn setup() -> Option<Repo> {
    match restic_on_path() {
        Some(r) => Some(Repo::new(r)),
        None => {
            eprintln!("note: restic is not on PATH, skipping the real-restic heal tests");
            None
        }
    }
}

#[test]
fn damaged_pack_is_found_and_healed_from_the_source() {
    let Some(r) = setup() else { return };
    let o = r.bak(&["verify"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(std::fs::read_to_string(r.p("state/last-verify.ts")).unwrap().trim().parse::<i64>().is_ok());
    assert_eq!(std::fs::read_to_string(r.p("state/verify.rc")).unwrap(), "0\n");
    let o = r.bak(&["heal"]);
    assert_eq!(o.status.code(), Some(0), "nothing to heal\n{}", text(&o));
    assert!(r.heal_logs().is_empty());

    let pack = r.damage();
    let pack_id = name(&pack);
    let o = r.bak(&["verify"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains(&format!("verify: damaged pack {pack_id}")), "{}", text(&o));
    assert!(out.contains("verify: damaged blob "), "{}", text(&o));
    assert_eq!(std::fs::read_to_string(r.p("state/verify.rc")).unwrap(), "1\n");

    let o = r.bak(&["heal"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    let big = r.src("big");
    assert!(out.contains(&format!("heal: recovered from source: {}", big.display())), "{}", text(&o));
    assert!(!out.contains("LOST"), "{}", text(&o));
    assert!(r.read_data_clean(), "restic check --read-data after heal");

    // the damaged pack is kept, twice: our copy and restic's own backup copy
    let q: Vec<PathBuf> = std::fs::read_dir(r.p("state/quarantine")).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(q.len(), 1);
    let kept: Vec<String> = std::fs::read_dir(&q[0]).unwrap().map(|e| name(&e.unwrap().path())).collect();
    assert!(kept.contains(&pack_id) && kept.contains(&format!("pack-{pack_id}")), "{kept:?}");
    // no heal snapshot left behind, the works snapshot is the original one
    let snaps = r.ok(&["snapshots", "--json"]);
    let snaps = String::from_utf8_lossy(&snaps.stdout);
    assert!(!snaps.contains("\"heal\""), "{snaps}");
    assert_eq!(snaps.matches("\"id\"").count(), 1, "{snaps}");

    let src = r.restore();
    for f in ["big", "small1", "small2"] {
        assert!(std::fs::read(src.join(f)).unwrap() == std::fs::read(r.src(f)).unwrap(), "{f} restores byte-for-byte");
    }
    let logs = r.heal_logs();
    assert_eq!(logs.len(), 1);
    let log = std::fs::read_to_string(&logs[0]).unwrap();
    assert!(log.contains(&format!("pack {pack_id}")) && log.contains(&format!("recovered_from_source {}", big.display())), "{log}");
    assert!(log.contains("final verify: clean") && !log.contains("lost"), "{log}");
    assert!(r.notified().contains("bak: healed damaged backup data"), "{}", r.notified());

    let o = r.bak(&["verify"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(r.p("state/last-verify.ts").exists());
}

#[test]
fn a_file_whose_source_is_gone_is_reported_lost_and_the_repo_repaired() {
    let Some(r) = setup() else { return };
    r.damage();
    std::fs::remove_file(r.src("big")).unwrap();
    let o = r.bak(&["heal"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    let lost: Vec<&str> = out.lines().filter(|l| l.starts_with("heal: LOST: ")).collect();
    assert_eq!(lost, vec![format!("heal: LOST: {}", r.src("big").display())], "{}", text(&o));
    assert!(out.contains("the local repository checks clean"), "{}", text(&o));
    assert!(r.read_data_clean(), "restic check --read-data after heal");

    let log = std::fs::read_to_string(&r.heal_logs()[0]).unwrap();
    let lost_lines: Vec<&str> = log.lines().filter(|l| l.starts_with("lost ")).collect();
    assert_eq!(lost_lines.len(), 1, "{log}");
    assert!(lost_lines[0].starts_with(&format!("lost {} (source gone", r.src("big").display())), "{log}");
    assert!(log.contains("repaired snapshots"), "{log}");
    assert!(r.notified().contains("bak: lost 1 file(s) to damaged backup data"), "{}", r.notified());

    // the snapshot keeps the other files intact
    let src = r.restore();
    for f in ["small1", "small2"] {
        assert!(std::fs::read(src.join(f)).unwrap() == std::fs::read(r.src(f)).unwrap(), "{f} restores byte-for-byte");
    }
    let o = r.bak(&["verify"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
}

#[test]
fn busy_locks_mean_could_not_run() {
    let Some(r) = setup() else { return };
    let held = boot_core::lock::try_lock(&r.p("state/lock-works")).unwrap().unwrap();
    let o = r.bak(&["verify"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("a backup is running"), "{}", text(&o));
    let o = r.bak(&["heal"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(String::from_utf8_lossy(&o.stderr).contains("lock-works still held after 2s"), "{}", text(&o));
    drop(held);
    let o = r.bak(&["heal"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
}

#[test]
fn a_file_whose_source_is_gone_comes_back_from_the_remote() {
    let Some(r) = setup() else { return };
    let remote = r.p("remote");
    let (rs, ls) = (remote.to_str().unwrap(), r.p("local"));
    let from = |args: &[&str]| {
        let mut c = Command::new(&r.restic);
        r.env(&mut c);
        let o = c.env("RESTIC_REPOSITORY", rs).env("RESTIC_FROM_REPOSITORY", &ls).env("RESTIC_FROM_PASSWORD", "heal-test-password").args(args).output().unwrap();
        assert!(o.status.success(), "{}", text(&o));
    };
    // what push does: same chunker params, the snapshot copied (the copy records `original` = the local id)
    from(&["init", "--copy-chunker-params"]);
    from(&["copy", "latest"]);
    r.damage();
    std::fs::remove_file(r.src("big")).unwrap();
    let o = r.bak_with(&["heal"], &[("BAK_REPOSITORY", &remote)]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains(&format!("heal: recovered from remote: {}", r.src("big").display())), "{}", text(&o));
    assert!(!out.contains("LOST"), "{}", text(&o));
    assert!(r.read_data_clean());
    let q = std::fs::read_dir(r.p("state/quarantine")).unwrap().next().unwrap().unwrap().path();
    let kept: Vec<String> = std::fs::read_dir(&q).unwrap().map(|e| name(&e.unwrap().path())).collect();
    assert_eq!(kept.len(), 2, "only the two pack copies stay in quarantine: {kept:?}");
    let src = r.restore();
    std::fs::write(r.src("big"), noise(700_000, 0x9e37_79b9_7f4a_7c15)).unwrap();
    for f in ["big", "small1", "small2"] {
        assert!(std::fs::read(src.join(f)).unwrap() == std::fs::read(r.src(f)).unwrap(), "{f} restores byte-for-byte");
    }
    // heal also left the remote untouched (still the one copied snapshot)
    let mut c = Command::new(&r.restic);
    r.env(&mut c);
    let o = c.env("RESTIC_REPOSITORY", rs).args(["snapshots", "--json"]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stdout).matches("\"id\"").count(), 1);
}
