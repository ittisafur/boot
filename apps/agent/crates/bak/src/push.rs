//! `bak push` (bash `cmd_push` / `push_tag`): per tag, local forget then `restic copy` of the tag's LATEST snapshot to
//! the remote with retries; exactly the ids listed before the copy are marked pushed.
use crate::ctx::{now, say, warn, Ctx};
use anyhow::{Context, Result};
use boot_core::config::ALL_TAGS;
use boot_core::proc::{last_line, which, Io, Run};
use boot_core::restic::Call;
use std::time::Duration;

/// push_tag results (bash return codes).
pub const OK: i32 = 0;
pub const FAILED: i32 = 1;
pub const OFFLINE: i32 = 2;
pub const LISTING_FAILED: i32 = 3;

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
    let mut rc = 0;
    for t in ALL_TAGS {
        local_forget_tag(ctx, t);
        match push_tag(ctx, t) {
            OK => {}
            OFFLINE => {
                push_alert_check(ctx);
                return Ok(0);
            }
            _ => rc = 1,
        }
    }
    if rc == 0 {
        ctx.write_now("last-push.ts")?;
        let _ = std::fs::remove_file(ctx.state("push-alert.ts"));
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

/// `push_tag` -> OK, FAILED (online but the copy failed), OFFLINE (network went away), LISTING_FAILED (tag skipped).
pub fn push_tag(ctx: &Ctx, tag: &str) -> i32 {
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
    let (local, remote) = (ctx.local(), ctx.remote.clone().unwrap_or_default());
    let mut args: Vec<String> = ["copy", "--retry-lock", "5m"].map(String::from).to_vec();
    args.extend(ctx.cfg.lim_args());
    args.push(latest.clone());
    let mut attempt = 1;
    let mut delay = ctx.cfg.push_backoff;
    loop {
        // like bash's `timeout "$BAK_PUSH_TIMEOUT" restic copy` (no -k): TERM, then wait for restic to finish its
        // cleanup. The copy inherits lock-remote, so the lock outlives a killed bak while restic still writes.
        let mut call = Call::new(&remote, &args).from(&local).timeout(ctx.cfg.push_timeout).kill_after(None);
        for fd in ctx.held_fds() {
            call = call.inherit_fd(fd);
        }
        let o = ctx.restic().run(call);
        if o.ok() {
            if mark_pushed(ctx, &ids).is_err() {
                warn(&format!("push {tag}: copied but could not update pushed.ids"));
                return FAILED;
            }
            return OK;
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
