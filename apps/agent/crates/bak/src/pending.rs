//! `bak pending-bytes` (estimated bytes of local snapshots not yet pushed) and `bak shutdown-push` (a bounded push
//! for ExecStop / poweroff, only when something small is pending).
use crate::ctx::{touch, warn, Ctx};
use anyhow::Result;
use boot_core::proc::Run;
use boot_core::restic::Snapshot;
use std::collections::HashSet;

/// python #1: sum `data_added_packed` (else `data_added`) over snapshots whose id is not in pushed.ids.
pub fn pending_sum(snaps: &[Snapshot], pushed: &HashSet<String>) -> u64 {
    snaps
        .iter()
        .filter(|s| !pushed.contains(&s.id))
        .map(|s| {
            let sm = s.summary.clone().unwrap_or_default();
            sm.data_added_packed.filter(|v| *v != 0).or(sm.data_added).unwrap_or(0)
        })
        .sum()
}

/// pushed.ids as python reads it: stripped, non-empty lines.
pub fn pushed_set(content: &str) -> HashSet<String> {
    content.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

/// The pending estimate; None when it cannot be known (the listing or pushed.ids could not be read).
pub fn pending_bytes(ctx: &mut Ctx) -> Result<Option<u64>> {
    ctx.setup_password()?;
    ctx.ensure_local()?;
    touch(&ctx.state("pushed.ids"));
    let snaps = match ctx.restic().snapshots(&ctx.local(), None, &[], None) {
        Ok(snaps) => snaps,
        Err(_) => {
            warn("pending-bytes: local snapshot listing failed");
            return Ok(None);
        }
    };
    match ctx.read_pushed() {
        Ok(p) => Ok(Some(pending_sum(&snaps, &pushed_set(&p)))),
        Err(e) => {
            warn(&format!("pending-bytes: cannot read pushed.ids ({e})"));
            Ok(None)
        }
    }
}

/// Prints the estimate; unknown prints the defer limit (unknown is not zero: sync-shutdown compares against it).
pub fn cmd_pending_bytes(ctx: &mut Ctx) -> Result<i32> {
    println!("{}", pending_bytes(ctx)?.unwrap_or(ctx.cfg.push_defer_bytes));
    Ok(0)
}

pub fn cmd_shutdown_push(ctx: &mut Ctx) -> Result<i32> {
    let defer = ctx.cfg.push_defer_bytes;
    let sec = ctx.cfg.shutdown_push;
    let slog = ctx.state("shutdown-push.log");
    std::fs::create_dir_all(&ctx.cfg.state_dir)?;
    if !ctx.cfg.push_in_vm && ctx.in_vm() {
        warn("shutdown-push: REFUSED: this is a virtual machine and must not write to the real remote (BACKUP_PUSH_IN_VM=1 overrides)");
        return Ok(0); // an ExecStop must not fail the shutdown
    }
    let append = |text: &str| {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(&slog) {
            let _ = f.write_all(text.as_bytes());
        }
    };
    let ts = || chrono::Local::now().format("%F %T").to_string();
    let slog_line = |msg: &str| {
        let l = format!("{} {msg}\n", ts());
        append(&l);
        eprint!("{l}");
    };
    ctx.setup_password()?;
    append(&format!("\n======== bak shutdown-push {} pid={} ========\nlog_file={}\n", ts(), std::process::id(), slog.display()));
    if !ctx.cfg.local_repo.is_dir() {
        slog_line("shutdown-push: no local repo");
        return Ok(0);
    }
    ctx.ensure_local()?;
    let Some(pending) = pending_bytes(ctx)? else {
        // never start a blocking push at shutdown on a guess
        slog_line("shutdown-push: pending unknown, deferring; bak-push.timer will upload later");
        return Ok(0);
    };
    if pending > defer {
        slog_line(&format!("shutdown-push: deferring {pending} bytes (limit {defer}); bak-push.timer will upload later"));
        return Ok(0);
    }
    if pending == 0 {
        slog_line("shutdown-push: nothing pending");
        return Ok(0);
    }
    slog_line(&format!("shutdown-push: {pending} bytes pending, pushing (timeout {}s)", sec.map(|d| d.as_secs()).unwrap_or(0)));
    let exe = std::env::current_exe()?;
    // `timeout <sec> bak push` (no -k): TERM, then wait; the push forwards it to restic, which stops cleanly
    let rc = match std::fs::OpenOptions::new().append(true).create(true).open(&slog) {
        Ok(f) => Run::new(exe).args(["push"]).timeout(sec).kill_after(None).output_to(f).run().map(|o| o.rc).unwrap_or(127),
        Err(_) => 1,
    };
    if rc != 0 {
        slog_line("shutdown-push: push finished with non-zero (ignored)");
    }
    slog_line(&format!("shutdown-push: done (full log: {})", slog.display()));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use boot_core::restic::{parse_snapshots, Summary};

    fn snap(id: &str, packed: Option<u64>, added: Option<u64>) -> Snapshot {
        Snapshot {
            id: id.into(),
            short_id: String::new(),
            time: String::new(),
            tags: None,
            summary: Some(Summary { data_added: added, data_added_packed: packed }),
        }
    }

    #[test]
    fn pending_math_like_python() {
        let snaps = vec![
            snap("a", Some(100), Some(300)),
            snap("b", None, Some(50)),
            snap("c", Some(0), Some(7)), // python: 0 is falsy -> data_added
            snap("d", None, None),
            snap("e", Some(1000), None),
            Snapshot { summary: None, ..snap("f", None, None) },
        ];
        let pushed = pushed_set("e\n  \n b \n");
        assert_eq!(pending_sum(&snaps, &pushed), 100 + 7);
        assert_eq!(pending_sum(&snaps, &HashSet::new()), 100 + 50 + 7 + 1000);
        let parsed = parse_snapshots(br#"[{"id":"x","summary":{"data_added":5,"data_added_packed":3}},{"id":"y"}]"#).unwrap();
        assert_eq!(pending_sum(&parsed, &HashSet::new()), 3);
    }
}
