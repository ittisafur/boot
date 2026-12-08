//! `bak push` (bash `cmd_push` / `push_tag`): per tag, local forget then `restic copy` of the tag's LATEST snapshot to
//! the remote with retries; exactly the ids listed before the copy are marked pushed. Rust-only on top of bash: a
//! verify gate (local `check --read-data` before anything new leaves the machine), no retries for damaged local
//! data, and one automatic `heal` per run.
use crate::ctx::{now, say, warn, Ctx};
use anyhow::{Context, Result};
use boot_core::config::ALL_TAGS;
use boot_core::proc::{last_line, which, Io, Run};
use boot_core::restic::Call;
use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// push_tag results (bash return codes, then Rust-only ones).
pub const OK: i32 = 0;
pub const FAILED: i32 = 1;
pub const OFFLINE: i32 = 2;
pub const LISTING_FAILED: i32 = 3;
/// The copy failed because the LOCAL data is damaged (see `is_corruption`): deterministic, so never retried; push
/// heals once and tries the tag again.
pub const CORRUPT: i32 = 4;
/// The tag's latest snapshot is newer than the last verify and the next one is not due yet (see `Gate`). Not a
/// failure: it goes on a later push, at most `BAK_VERIFY_MIN_INTERVAL` from now.
pub const WAITING: i32 = 5;

/// What restic prints when a blob it reads back from the local repository is not what was stored:
/// - `ciphertext verification failed`: the blob's MAC does not match (bit rot after encryption; the 2026-12-08
///   `Fatal: decrypting blob <data/e773884a> from pack 53f5…: ciphertext verification failed`);
/// - `decrypting blob`: the prefix restic puts on every decryption failure of a blob (also "ciphertext too short",
///   invalid nonce, ...);
/// - `hash mismatch` / `wrong data returned`: the plaintext decrypts but its SHA-256 is not the blob id (damaged
///   before encryption; the second is restic 0.20's wording when it loads such a blob);
/// - `Detected data corruption`: restic's own check while saving a blob (`Detected data corruption while saving
///   blob …`, 2026-11-17), which `copy` runs as it re-saves blobs in the target.
///
/// None of them can be fixed by trying again, unlike network or lock errors.
pub const CORRUPTION_MARKERS: [&str; 5] =
    ["ciphertext verification failed", "decrypting blob", "hash mismatch", "wrong data returned", "Detected data corruption"];

/// Whether restic's stderr says the local data is damaged (any of `CORRUPTION_MARKERS`).
pub fn is_corruption(stderr: &str) -> bool {
    stderr.lines().any(|l| CORRUPTION_MARKERS.iter().any(|m| l.contains(m)))
}

/// The last stderr line naming the damage (cut like `last_line`), else the last line.
pub fn corruption_line(stderr: &[u8]) -> String {
    let s = String::from_utf8_lossy(stderr);
    match s.lines().rev().find(|l| is_corruption(l)) {
        Some(l) => last_line(l.as_bytes(), 160),
        None => last_line(stderr, 160),
    }
}

/// `cmd_push` -> exit code. Err = `die` (exit 1 before the report). The remote lock stays held until the process
/// exits, as with bash's `exec 8>`.
pub fn cmd_push(ctx: &mut Ctx) -> Result<i32> {
    if !ctx.cfg.push_in_vm && ctx.in_vm() {
        warn("push: REFUSED: this is a virtual machine and must not write to the real remote (BACKUP_PUSH_IN_VM=1 overrides)");
        return Ok(1);
    }
    ctx.setup_password()?;
    if !ctx.cfg.local_repo.is_dir() {
        say("push: no local repository yet, nothing to push");
        return Ok(0);
    }
    if !ctx.remote_cfg() {
        say("push: no remote configured");
        return Ok(0);
    }
    let lock_path = ctx.state("lock-remote");
    let Some(lock) = boot_core::lock::try_lock(&lock_path).with_context(|| format!("cannot lock {}", lock_path.display()))? else {
        say("push: another push/maintenance is running");
        return Ok(0);
    };
    ctx.locks.push(lock);
    if ctx.stamp("push-first-attempt.ts").is_empty() {
        ctx.write_now("push-first-attempt.ts")?;
    }
    ctx.write_now("push-last-attempt.ts")?;
    if !ctx.remote_online() {
        say("push: offline, will retry");
        push_alert_check(ctx);
        return Ok(0);
    }
    if !init_remote(ctx) {
        push_alert_check(ctx);
        warn("push: remote repository not usable");
        return Ok(1);
    }
    let (local, remote) = (ctx.local(), ctx.remote.clone().unwrap_or_default());
    ctx.restic().run(Call::new(&remote, ["unlock"]).io(Io::Null, Io::Null));
    ctx.restic().run(Call::new(&local, ["unlock"]).io(Io::Null, Io::Null));
    if !chunker_guard(ctx) {
        return Ok(1);
    }
    let mut gate = open_gate(ctx);
    let mut heal = HealRun::default();
    // damage verify found before any copy: heal first, then every tag goes through the loop as usual
    let mut verify_damage = false;
    if gate.as_ref().is_some_and(|g| g.hold == Hold::Damaged) {
        if heal_once(ctx, &mut heal) {
            reopen_after_heal(ctx, &mut gate);
        } else {
            verify_damage = true;
        }
    }
    let mut rc = 0;
    // tags held by the verify gate: not a failure (rc stays 0), but not a successful push either, so last-push.ts
    // stays put and push_alert_check still fires if verification never gets to run (e.g. tag locks always busy)
    let mut waiting = 0;
    let mut corrupt: Vec<&str> = Vec::new();
    for t in ALL_TAGS {
        local_forget_tag(ctx, t);
        match push_tag(ctx, t, gate.as_ref()) {
            OK => {}
            WAITING => waiting += 1,
            OFFLINE => {
                if verify_damage {
                    corrupt_alert(ctx, &[], heal.log.as_deref());
                }
                push_alert_check(ctx);
                return Ok(0);
            }
            CORRUPT => corrupt.push(t),
            _ => rc = 1,
        }
    }
    // a copy that hit damaged data: heal (once per run), then one more copy of just those tags
    let mut damaged: Vec<&str> = Vec::new();
    if !corrupt.is_empty() && heal_once(ctx, &mut heal) {
        reopen_after_heal(ctx, &mut gate);
        for t in corrupt {
            match push_tag(ctx, t, gate.as_ref()) {
                OK => {}
                WAITING => waiting += 1,
                OFFLINE => {
                    push_alert_check(ctx);
                    return Ok(0);
                }
                CORRUPT => {
                    warn(&format!("push {t}: still damaged after heal"));
                    damaged.push(t);
                }
                _ => rc = 1,
            }
        }
    } else {
        damaged = corrupt;
    }
    if verify_damage || !damaged.is_empty() {
        rc = 1;
        corrupt_alert(ctx, &damaged, heal.log.as_deref());
    }
    if rc == 0 && waiting > 0 {
        say(&format!("push: ok, {waiting} tag(s) waiting for verification (last-push.ts unchanged)"));
    } else if rc == 0 {
        ctx.write_now("last-push.ts")?;
        let _ = std::fs::remove_file(ctx.state("push-alert.ts"));
        let _ = std::fs::remove_file(ctx.state("corrupt-alert.ts"));
        say("push: ok");
        remote_size_refresh_if_stale(ctx);
    }
    push_alert_check(ctx);
    Ok(rc)
}

/// `init_remote`: Ok when `cat config` works; initialise (copying the local chunker params) when the error says the
/// repository does not exist; anything else prints restic's last two lines and fails.
pub fn init_remote(ctx: &Ctx) -> bool {
    let (local, remote) = (ctx.local(), ctx.remote.clone().unwrap_or_default());
    let o = ctx.restic().run(Call::new(&remote, ["cat", "config"]).io(Io::Null, Io::Capture));
    if o.ok() {
        return true;
    }
    let err = String::from_utf8_lossy(&o.stderr).to_lowercase();
    let missing = ["is there a repository", "unable to open config file", "does not exist", "nosuchbucket", "not found"];
    if missing.iter().any(|m| err.contains(m)) {
        say("initialising remote repository");
        let o = ctx.restic().run(Call::new(&remote, ["init", "--copy-chunker-params"]).from(&local).io(Io::Null, Io::Inherit));
        if !o.ok() {
            warn("remote init failed");
            return false;
        }
        return true;
    }
    eprintln!("{}", crate::ctx::tail_lines(&o.stderr, 2));
    false
}

/// `chunker_guard`: true = ok to copy. Differing polynomials would re-upload everything.
pub fn chunker_guard(ctx: &Ctx) -> bool {
    let (local, remote) = (ctx.local(), ctx.remote.clone().unwrap_or_default());
    let (Some(l), Some(r)) = (ctx.restic().chunker_polynomial(&local), ctx.restic().chunker_polynomial(&remote)) else {
        return true; // unreadable here is handled by the copy itself
    };
    if l == r {
        return true;
    }
    if ctx.cfg.allow_reupload {
        warn(&format!("push: chunker polynomials differ (local {l}, remote {r}); BAK_PUSH_ALLOW_REUPLOAD=1 set, continuing (full re-upload)"));
        return true;
    }
    warn(&format!("push REFUSED: the local and remote repositories use different chunker polynomials (local {l}, remote {r})."));
    warn("restic cannot deduplicate across them, so this push would re-upload every tag's latest snapshot in full and could blow the R2 budget.");
    warn(&format!(
        "fix: recreate the local repo from the remote's params (move {local} aside, run: bak init, then restore/re-run backups),"
    ));
    warn("or knowingly accept the cost with: BAK_PUSH_ALLOW_REUPLOAD=1 bak push");
    false
}

/// `local_forget_tag`: keep_for on the LOCAL repo, no prune, best effort.
pub fn local_forget_tag(ctx: &Ctx, tag: &str) {
    let mut args: Vec<String> = ["forget", "--retry-lock", "2m", "--group-by", "host,tags", "--tag", tag].map(String::from).to_vec();
    args.extend(ctx.cfg.keep_for(tag));
    let o = ctx.restic().run(Call::new(&ctx.local(), args).merged());
    if !o.ok() {
        warn(&format!("push {tag}: local forget failed ({}); copying the latest snapshot anyway", last_line(&o.stdout, 120)));
    }
}

/// `push_tag` -> OK, FAILED (online but the copy failed), OFFLINE (network went away), LISTING_FAILED (tag skipped),
/// CORRUPT (the copy read damaged local data: not retried), WAITING. With a verify gate, a latest snapshot it has not
/// cleared is not copied (see `Gate::check`).
pub fn push_tag(ctx: &Ctx, tag: &str, gate: Option<&Gate>) -> i32 {
    let Ok(mut ids) = ctx.local_ids(Some(tag), &[]) else {
        warn(&format!("push {tag}: skipped (cannot list local snapshots)"));
        return LISTING_FAILED;
    };
    if ids.is_empty() {
        return OK; // nothing of this tag yet
    }
    // --latest 1 is per host+paths group: restic sorts oldest first, take the last
    let Ok(latest) = ctx.local_ids(Some(tag), &["--latest", "1"]) else {
        warn(&format!("push {tag}: skipped (cannot read the latest snapshot id)"));
        return LISTING_FAILED;
    };
    let Some(latest) = latest.last().cloned() else {
        warn(&format!("push {tag}: skipped (no latest snapshot id)"));
        return LISTING_FAILED;
    };
    // a latest id made after the first listing is still copied; only listed ids up to it get marked
    if let Some(i) = ids.iter().position(|i| *i == latest) {
        ids.truncate(i + 1);
    }
    if let Some(rc) = gate.and_then(|g| g.check(ctx, tag, &latest)) {
        return rc;
    }
    let (local, remote) = (ctx.local(), ctx.remote.clone().unwrap_or_default());
    let mut args: Vec<String> = ["copy", "--retry-lock", "5m"].map(String::from).to_vec();
    args.extend(ctx.cfg.lim_args());
    args.push(latest.clone());
    let mut attempt = 1;
    let mut delay = ctx.cfg.push_backoff;
    loop {
        // like bash's `timeout "$BAK_PUSH_TIMEOUT" restic copy` (no -k): TERM, then wait for restic to finish its
        // cleanup. The copy inherits lock-remote, so the lock outlives a killed bak while restic still writes.
        // stderr is captured to classify the failure and then passed on, so the journal still has restic's words
        // (stdout, the progress, stays live)
        let mut call = Call::new(&remote, &args).from(&local).timeout(ctx.cfg.push_timeout).kill_after(None).io(Io::Inherit, Io::Capture);
        for fd in ctx.held_fds() {
            call = call.inherit_fd(fd);
        }
        let o = ctx.restic().run(call);
        let _ = std::io::stderr().write_all(&o.stderr);
        if o.ok() {
            if mark_pushed(ctx, &ids).is_err() {
                warn(&format!("push {tag}: copied but could not update pushed.ids"));
                return FAILED;
            }
            return OK;
        }
        // checked before the network: a damaged blob fails the same way on every attempt (3 retries were ~7 min)
        if is_corruption(&String::from_utf8_lossy(&o.stderr)) {
            warn(&format!("push {tag}: local data is damaged ({}); not retrying", corruption_line(&o.stderr)));
            return CORRUPT;
        }
        if !ctx.remote_online() {
            warn(&format!("push {tag}: network went away (will resume on the next run)"));
            return OFFLINE;
        }
        if attempt >= ctx.cfg.push_retries {
            warn(&format!("push {tag}: failed after {attempt} attempts (rc={})", o.rc));
            return FAILED;
        }
        warn(&format!("push {tag}: attempt {attempt} failed (rc={}); retrying in {delay}s", o.rc));
        (ctx.hooks.sleep)(Duration::from_secs(delay));
        delay *= 2;
        attempt += 1;
    }
}

// ---------- verify gate and heal (Rust-only) ----------

/// Why a snapshot the last verify did not cover is held back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// The next verify is not due yet: WAITING, not a failure.
    Wait,
    /// A verify was due but could not run: FAILED, so last-push.ts stays put and push_alert_check still fires if it
    /// keeps happening.
    Unverified,
    /// Verify found damage that was not healed: CORRUPT (a critical notification, no copy).
    Damaged,
}

/// The verify gate of one push run (`BAK_VERIFY=1`, the default). Nothing reaches R2 that a local
/// `check --read-data` has not read back clean, so data damaged before encryption (a valid MAC over wrong content,
/// which `restic copy` would upload as-is) stays home.
///
/// The rule:
/// - A snapshot is *verified* when its file `<local>/snapshots/<id>` was written (mtime) strictly before the cut-off,
///   the time the last clean verify *started* (`last-verify.ts`, whole seconds; this run's own verify to the
///   nanosecond, so a backup that just finished is not held back by rounding). restic writes that file last, after the packs and
///   the index, so everything it references was in the index `check` read. A snapshot that finished while a check was
///   running counts as unverified. An id already in pushed.ids is never held (copying it again changes nothing).
/// - At the start of a push, when some unpushed snapshot is unverified AND (no verify has run yet, or the last one is
///   at least `BAK_VERIFY_MIN_INTERVAL` seconds old), verify runs now, holding every tag lock (`check` is exclusive;
///   when a `bak run` holds one, verify is skipped this run and is still due on the next). Clean: the cut-off becomes
///   now.
/// - Then each tag copies its latest snapshot only if that one is verified. Otherwise it waits (WAITING, not a
///   failure) when the throttle skipped the verify, FAILED when the verify could not run, CORRUPT when it found damage
///   that `heal` did not repair.
///
/// So a snapshot waits at most `BAK_VERIFY_MIN_INTERVAL` (plus the time to the next push run that finds no backup
/// running): the first such push after the interval verifies it. With nothing new no verify runs at all, and after a
/// quiet spell the first new snapshot is verified at once. A snapshot `heal` rewrote (`repair snapshots`: new id,
/// `original` = the old one) was written before heal's final verify started, so it is cleared without another
/// verify; its copy finds it "already copied" when the remote has the old one, and it is marked pushed.
pub struct Gate {
    /// Since the epoch, when the last clean verify started; None: none ran yet.
    pub cutoff: Option<Duration>,
    pub hold: Hold,
    pushed: HashSet<String>,
}

impl Gate {
    pub fn cleared(&self, ctx: &Ctx, id: &str) -> bool {
        self.pushed.contains(id) || matches!((snapshot_mtime(ctx, id), self.cutoff), (Some(m), Some(c)) if m < c)
    }

    /// None: copy the tag's `latest`; Some(rc): it is held back.
    pub fn check(&self, ctx: &Ctx, tag: &str, latest: &str) -> Option<i32> {
        if self.cleared(ctx, latest) {
            return None;
        }
        Some(match self.hold {
            Hold::Wait => {
                say(&format!("push {tag}: waiting for verification"));
                WAITING
            }
            Hold::Unverified => {
                warn(&format!("push {tag}: not copied (its latest snapshot could not be verified)"));
                FAILED
            }
            Hold::Damaged => {
                warn(&format!("push {tag}: not copied (the local repository has damaged data)"));
                CORRUPT
            }
        })
    }
}

/// When the snapshot file was written (since the epoch); None when it cannot be read.
pub fn snapshot_mtime(ctx: &Ctx, id: &str) -> Option<Duration> {
    let m = std::fs::metadata(ctx.cfg.local_repo.join("snapshots").join(id)).ok()?.modified().ok()?;
    m.duration_since(UNIX_EPOCH).ok()
}

/// `last-verify.ts` (written by every clean verify): its first number.
pub fn verify_stamp(ctx: &Ctx) -> Option<i64> {
    ctx.stamp("last-verify.ts").split_whitespace().next()?.parse().ok()
}

fn secs(s: i64) -> Duration {
    Duration::from_secs(s.max(0) as u64)
}

/// Builds the gate, running verify when due (see `Gate`). None when BAK_VERIFY=0.
pub fn open_gate(ctx: &Ctx) -> Option<Gate> {
    if !ctx.cfg.verify {
        return None;
    }
    let pushed = ctx.read_pushed().map(|p| p.lines().map(str::to_string).collect()).unwrap_or_default();
    let stamp = verify_stamp(ctx);
    let mut g = Gate { cutoff: stamp.map(secs), hold: Hold::Wait, pushed };
    // a failed listing (already warned) counts as "something new": the copy needs a verified latest anyway
    let new = ctx.unpushed_ids().map(|ids| ids.iter().filter(|i| !g.cleared(ctx, i)).count()).unwrap_or(1);
    let due = stamp.is_none_or(|c| now() - c >= ctx.cfg.verify_min_interval);
    if new == 0 || !due {
        return Some(g);
    }
    // `check` takes an exclusive restic lock: never while a `bak run` holds its tag lock (it would stall the backup)
    let tag_locks = match crate::verify::try_tag_locks(ctx) {
        Ok(Some(l)) => l,
        Ok(None) => {
            say("push: a backup is running, verification waits for the next push");
            return Some(g);
        }
        Err(e) => {
            warn(&format!("push: verify could not run ({e:#}); unverified snapshots are not copied"));
            g.hold = Hold::Unverified;
            return Some(g);
        }
    };
    say(&format!("push: verifying the local repository ({new} new snapshot(s))"));
    let started = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let r = crate::verify::run(ctx);
    drop(tag_locks);
    if !r.ran {
        warn(&format!("push: verify could not run ({}); unverified snapshots are not copied", last_line(r.output_tail.as_bytes(), 160)));
        g.hold = Hold::Unverified;
    } else if r.clean {
        // verify stamped its start in whole seconds for the next runs; this run knows it more precisely
        g.cutoff = Some(started);
    } else {
        warn(&format!("push: verify found damaged data ({} pack(s), {} blob(s))", r.damaged_packs.len(), r.damaged_blobs.len()));
        g.hold = Hold::Damaged;
    }
    Some(g)
}

/// After a clean heal: its final verify set last-verify.ts, and nothing is damaged any more.
fn reopen_after_heal(ctx: &Ctx, gate: &mut Option<Gate>) {
    if let Some(g) = gate.as_mut() {
        g.cutoff = verify_stamp(ctx).map(secs).or(g.cutoff);
        g.hold = Hold::Wait;
    }
}

/// One push run's use of `heal`.
#[derive(Default)]
struct HealRun {
    tried: bool,
    log: Option<PathBuf>,
}

/// `heal` at most once per push run (push already holds lock-remote). true = it left the local repository clean, so
/// the damaged tags get one more copy. BAK_HEAL=0: never, the damage is only reported.
fn heal_once(ctx: &mut Ctx, h: &mut HealRun) -> bool {
    if h.tried {
        return false;
    }
    h.tried = true;
    if !ctx.cfg.heal {
        warn("push: damaged local data is not repaired (BAK_HEAL=0); run: bak heal");
        return false;
    }
    say("push: damaged local data, running heal");
    match crate::heal::run(ctx, &crate::heal::HealOpts { hold_remote_lock: true }) {
        Ok(o) => {
            h.log = o.log;
            if !o.clean {
                warn("push: heal could not repair the local repository");
            }
            o.clean
        }
        Err(e) => {
            warn(&format!("push: heal failed ({e:#})"));
            false
        }
    }
}

/// A critical notification that damaged local data keeps snapshots out of R2, at most every 6 h (own stamp
/// `corrupt-alert.ts`, the same throttle as `push_alert_check`). `tags` empty: verify found the damage and no tag's
/// latest copy was held by it.
pub fn corrupt_alert(ctx: &Ctx, tags: &[&str], heal_log: Option<&std::path::Path>) {
    let last = ctx.stamp("corrupt-alert.ts").trim().parse::<i64>().unwrap_or(0);
    if now() - last < 21600 {
        return;
    }
    let what = if tags.is_empty() { "local".to_string() } else { tags.join(", ") };
    let see = match heal_log {
        Some(l) => format!("Heal log: {}. Retry with: bak heal", l.display()),
        None => "Repair with: bak heal".to_string(),
    };
    (ctx.hooks.notify)(&format!("bak: {what} backup data is damaged"), &format!("Not copied to R2; other tags keep pushing. {see}"));
    let _ = ctx.write_now("corrupt-alert.ts");
}

/// `mark_pushed`: merge `ids` into pushed.ids (sorted, unique) through an atomic rename.
pub fn mark_pushed(ctx: &Ctx, ids: &[String]) -> std::io::Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let path = ctx.state("pushed.ids");
    let tmp = ctx.state("pushed.ids.new");
    let old = ctx.read_pushed()?; // unreadable is a failure: never rewrite it from nothing
    std::fs::write(&tmp, merge_ids(&old, ids))?;
    std::fs::rename(&tmp, &path)
}

/// `{ cat pushed.ids; printf '%s\n' ids; } | sort -u`
pub fn merge_ids(old: &str, ids: &[String]) -> String {
    let mut all: Vec<&str> = old.lines().chain(ids.iter().map(String::as_str)).collect();
    all.sort_unstable();
    all.dedup();
    all.iter().map(|l| format!("{l}\n")).collect()
}

/// `push_alert_check`: a critical notification after PUSH_ALERT_HOURS unpushed, at most every 6 h.
pub fn push_alert_check(ctx: &Ctx) {
    let Ok(ids) = ctx.unpushed_ids() else { return }; // listing failed (already warned): no decision possible
    let unp = ids.len();
    if unp == 0 {
        return;
    }
    let num = |s: String| s.trim().parse::<i64>().ok();
    let base = num(ctx.stamp("last-push.ts")).or_else(|| num(ctx.stamp("push-first-attempt.ts"))).unwrap_or_else(now);
    let age = now() - base;
    if age >= ctx.cfg.push_alert_hours * 3600 {
        let last = num(ctx.stamp("push-alert.ts")).unwrap_or(0);
        if now() - last >= 21600 {
            (ctx.hooks.notify)(
                &format!("bak: not pushed for {}h", age / 3600),
                &format!("{unp} local snapshot(s) are not in R2 yet. Local backups are fine. See: bak status"),
            );
            let _ = ctx.write_now("push-alert.ts");
        }
    }
}

/// Whether the remote-size cache ("ts bytes objects src") is older than BAK_REMOTE_SIZE_TTL (or unreadable).
pub fn remote_size_stale(ctx: &Ctx) -> bool {
    let rs = std::fs::read_to_string(ctx.state("remote-size")).unwrap_or_default();
    let first = rs.lines().next().unwrap_or("").split_whitespace().next().unwrap_or("");
    let rs_ts: i64 = if !first.is_empty() && first.bytes().all(|b| b.is_ascii_digit()) { first.parse().unwrap_or(0) } else { 0 };
    now() - rs_ts >= ctx.cfg.remote_size_ttl
}

/// bash `remote_size_refresh` rc: 0 ok, 1 measuring failed (warn here), 2 no tools (bash already warned). Anything
/// else can only come from running it (timeout, bak-sh missing) and is a failure too.
pub fn size_refresh_warns(rc: i32) -> bool {
    rc != 0 && rc != 2
}

/// The R2 size cache, refreshed when stale through `$BAK_SH remote-size-refresh` (bash's own `remote_size_refresh`:
/// live listing, restic stats fallback, cf-size, and the over-budget notification). Phase 1; never fails the push.
/// Returns the rc when it ran.
pub fn remote_size_refresh_if_stale(ctx: &Ctx) -> Option<i32> {
    if !remote_size_stale(ctx) {
        return None;
    }
    let Some(sh) = &ctx.cfg.bak_sh else {
        warn("push: R2 size refresh skipped (no bash bak: BAK_SH is not set)");
        return None;
    };
    let rc = Run::new(sh)
        .args(["remote-size-refresh"])
        .env("BAK_SH_FALLBACK", "1")
        .io(Io::Null, Io::Inherit)
        .no_stdin()
        .timeout(Some(Duration::from_secs(300)))
        .kill_after(Some(Duration::from_secs(2)))
        .run()
        .map(|o| o.rc)
        .unwrap_or(127);
    if size_refresh_warns(rc) {
        warn("push: could not refresh the R2 size (bak status shows the older value)");
    }
    Some(rc)
}

// ---------- boot-agent browse-push hook (after a push that moved last-push.ts) ----------

fn utc_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn append(path: &std::path::Path, line: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(path) {
        let _ = f.write_all(line.as_bytes());
    }
}

/// `timeout --kill-after=5 <t> <bin> [args] >>log 2>&1 </dev/null`, framed by `== ...` lines; returns rc.
fn logged_run(ctx: &Ctx, bin: &str, args: &[&str], log: &str, label: &str, timeout: Option<Duration>) -> i32 {
    let _ = std::fs::create_dir_all(&ctx.cfg.state_dir);
    let log = ctx.state(log);
    append(&log, &format!("== {} {label}\n", utc_iso()));
    let rc = match std::fs::OpenOptions::new().append(true).create(true).open(&log) {
        Ok(f) => {
            let r = Run::new(bin).args(args).timeout(timeout).kill_after(Some(Duration::from_secs(5))).output_to(f).no_stdin();
            r.run().map(|o| o.rc).unwrap_or(127)
        }
        Err(_) => 1,
    };
    append(&log, &format!("== rc={rc}\n"));
    rc
}

/// `browse_hook`: best effort, never changes bak's exit code.
pub fn browse_hook(ctx: &Ctx) {
    if !ctx.cfg.browse || which("boot-agent").is_none() {
        return;
    }
    if !ctx.cfg.status_in_vm && ctx.in_vm() {
        return;
    }
    if logged_run(ctx, "boot-agent", &["browse-push"], "browse-push.log", "browse-push", ctx.cfg.browse_timeout) == 0 {
        let _ = ctx.write_now("browse-last.ts");
    }
    if !ctx.cfg.history_browse || which("boot-history-push").is_none() {
        return;
    }
    logged_run(ctx, "boot-history-push", &[], "history-browse-push.log", "history-browse-push", ctx.cfg.history_browse_timeout);
}

#[cfg(test)]
mod tests;
