//! `bak verify` (Rust-only): a full local `restic check --read-data`, parsed into the damaged pack and blob ids.
//! On this machine (no ECC) a blob can be corrupted in RAM before restic writes it: mode A (wrong plaintext under a
//! valid MAC: `wrong data returned, hash is ...`) or mode B (`ciphertext verification failed`). Reading every pack is
//! the only way to see either before `restic copy` stalls on it (B) or ships it to R2 (A); locally it takes seconds.
//!
//! restic 0.20 `check` takes an EXCLUSIVE repository lock, so it waits for running backups (`--retry-lock 5m`) and
//! backups started meanwhile wait for it (bash `bak run` uses `--retry-lock 10m`). `cmd_verify` also runs under
//! `lock-remote` and only when no tag lock is held, so it never delays a running `bak run`.
use crate::ctx::{now, say, tail_lines, warn, Ctx};
use anyhow::{Context, Result};
use boot_core::config::ALL_TAGS;
use boot_core::lock::{try_lock, Lock};
use boot_core::restic::Call;

/// What one verify found.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct VerifyResult {
    /// restic check got to its verdict (false: it could not run, e.g. the repository is locked or unreadable).
    pub ran: bool,
    pub clean: bool,
    /// Packs restic reported damaged (the ones `restic repair packs` takes), full ids, sorted.
    pub damaged_packs: Vec<String>,
    /// Blobs that failed to decrypt or hash, or that the index no longer has, full ids, sorted.
    pub damaged_blobs: Vec<String>,
    /// The last lines of restic's output, for messages and logs.
    pub output_tail: String,
}

impl VerifyResult {
    /// `bak verify`'s exit code: 0 clean, 1 damaged, 2 could not run.
    pub fn rc(&self) -> i32 {
        match (self.ran, self.clean) {
            (false, _) => 2,
            (true, true) => 0,
            (true, false) => 1,
        }
    }
}

/// Local `restic check --read-data` at idle priority. Writes `verify.rc` (the `rc()` code) always and
/// `last-verify.ts` (the time the check STARTED: anything older was read) when clean. Takes no bak lock itself: the
/// caller holds what it needs (`cmd_verify`, push, heal).
pub fn run(ctx: &Ctx) -> VerifyResult {
    let started = now();
    let o = ctx.restic().run(Call::new(&ctx.local(), ["check", "--retry-lock", "5m", "--read-data"]).merged().low_priority());
    let out = String::from_utf8_lossy(&o.stdout);
    let (damaged_packs, damaged_blobs) = parse_check_output(&out);
    // rc 1 covers both "errors found" and "could not check at all"; only the former ends with this verdict line
    let ran = o.ok() || out.contains("repository contains errors");
    let r = VerifyResult { ran, clean: o.ok(), damaged_packs, damaged_blobs, output_tail: tail_lines(&o.stdout, 20) };
    if let Err(e) = std::fs::write(ctx.state("verify.rc"), format!("{}\n", r.rc())) {
        warn(&format!("verify: cannot write verify.rc ({e})"));
    }
    if r.clean {
        if let Err(e) = std::fs::write(ctx.state("last-verify.ts"), format!("{started}\n")) {
            warn(&format!("verify: cannot write last-verify.ts ({e})"));
        }
    }
    r
}

/// The 64-hex id starting at byte `i` of `s`, when it is exactly 64 lowercase hex digits (not part of a longer run).
fn hex64_at(s: &str, i: usize) -> Option<&str> {
    let id = s.get(i..i + 64)?;
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    (id.bytes().all(hex) && !s.as_bytes().get(i + 64).copied().is_some_and(hex)).then_some(id)
}

/// Every id that directly follows `word` in `line`, with what comes right after it.
fn ids_after<'a>(line: &'a str, word: &str) -> Vec<(&'a str, &'a str)> {
    line.match_indices(word).filter_map(|(i, _)| hex64_at(line, i + word.len()).map(|id| (id, &line[i + word.len() + 64..]))).collect()
}

/// Damaged (packs, blobs) from `restic check` output (also any restic output naming corrupted blobs, such as a
/// failed `copy`). Full ids, deduplicated, sorted. Forms (restic 0.20):
/// - `pack <P> contains N errors: [blob <B>: decrypting blob ... failed: ciphertext verification failed ...]` (B)
/// - `pack <P> contains N errors: [blob <B>: read blob ...: wrong data returned, hash is <H> ...]` (A; H is not a blob)
/// - `restic repair packs <P> [<P>...]` (check's own advice)
/// - `tree <T>: file "x" blob <B> not found in index` (a blob already dropped by an earlier, unfinished repair)
/// - `Detected data corruption while saving blob <B>: hash mismatch` (copy/backup)
///
/// `unexpected pack id <H>` (the hash a damaged pack file now has) names no pack of the repository and is ignored.
pub fn parse_check_output(out: &str) -> (Vec<String>, Vec<String>) {
    let mut packs: Vec<String> = Vec::new();
    let mut blobs: Vec<String> = Vec::new();
    for line in out.lines() {
        for (id, rest) in ids_after(line, "pack ") {
            if rest.starts_with(" contains ") {
                packs.push(id.to_string());
            }
        }
        if let Some(i) = line.find("restic repair packs ") {
            let mut j = i + "restic repair packs ".len();
            while let Some(id) = hex64_at(line, j) {
                packs.push(id.to_string());
                j += 65;
            }
        }
        for (id, rest) in ids_after(line, "blob ") {
            if rest.starts_with(':') || rest.starts_with(" not found in index") {
                blobs.push(id.to_string());
            }
        }
    }
    for v in [&mut packs, &mut blobs] {
        v.sort_unstable();
        v.dedup();
    }
    (packs, blobs)
}

/// The tag locks of every backup set, without waiting. None when any is held (a `bak run` is backing up): the
/// exclusive check would stall it, so verify waits for a later run instead.
pub fn try_tag_locks(ctx: &Ctx) -> Result<Option<Vec<Lock>>> {
    let mut held = Vec::new();
    for t in ALL_TAGS {
        let p = ctx.state(&format!("lock-{t}"));
        match try_lock(&p).with_context(|| format!("cannot lock {}", p.display()))? {
            Some(l) => held.push(l),
            None => return Ok(None),
        }
    }
    Ok(Some(held))
}

fn print_damage(r: &VerifyResult) {
    for p in &r.damaged_packs {
        say(&format!("verify: damaged pack {p}"));
    }
    for b in &r.damaged_blobs {
        say(&format!("verify: damaged blob {b}"));
    }
}

/// `bak verify` -> 0 clean, 1 damaged (ids printed), 2 could not run (no restic, busy, locked, unreadable).
pub fn cmd_verify(ctx: &mut Ctx) -> Result<i32> {
    if let Err(e) = ctx.setup_password() {
        warn(&format!("verify: {e:#}"));
        return Ok(2);
    }
    if !ctx.cfg.local_repo.is_dir() {
        say("verify: no local repository yet, nothing to verify");
        return Ok(0);
    }
    let lp = ctx.state("lock-remote");
    let Some(remote_lock) = try_lock(&lp).with_context(|| format!("cannot lock {}", lp.display()))? else {
        say("verify: a push/maintenance is running, try again later");
        return Ok(2);
    };
    let Some(tag_locks) = try_tag_locks(ctx)? else {
        say("verify: a backup is running, try again later");
        return Ok(2);
    };
    ctx.locks.push(remote_lock);
    ctx.locks.extend(tag_locks);
    let r = run(ctx);
    match r.rc() {
        0 => say("verify: ok, no errors"),
        1 => {
            print_damage(&r);
            if r.damaged_packs.is_empty() && r.damaged_blobs.is_empty() {
                eprintln!("{}", r.output_tail);
            }
            warn("verify: the local repository has damaged data (bak heal repairs it)");
        }
        _ => {
            eprintln!("{}", r.output_tail);
            warn("verify: could not check the local repository");
        }
    }
    Ok(r.rc())
}

#[cfg(test)]
mod tests {
    use super::*;

    const P1: &str = "53f5fe711fca9dc82eb83d746720896f036909070ac996f111811504cac6b29d";
    const B1: &str = "e773884a5c3629538146cc60d292dced56be0fa9ec2c1b9d2e109f960f0b76c9";

    /// Today's real output (mode B, the pack file itself intact).
    #[test]
    fn parses_ciphertext_failure() {
        let out = format!(
            "using temporary cache in /tmp/restic-check-cache-1\ncreate exclusive lock for repository\nload indexes\n\
             check all packs\ncheck snapshots, trees and blobs\nread all data\n\
             pack {P1} contains 1 errors: [blob {B1}: decrypting blob <data/e773884a> from pack {P1} failed: ciphertext verification failed]\n\n\
             The repository contains damaged pack files. ...\n\nrestic repair packs {P1}\nrestic repair snapshots --forget\n\n\
             Fatal: repository contains errors\n"
        );
        assert_eq!(parse_check_output(&out), (vec![P1.to_string()], vec![B1.to_string()]));
    }

    /// Mode A as restic 0.20 reports it (reproduced in a scratch repo): the hash after "hash is" and the
    /// "unexpected pack id" are not ids of the repository.
    #[test]
    fn parses_wrong_data_and_ignores_other_hashes() {
        let p = "08c9ba1eeaca71b5d25b1afce23216be00b582c1e70a0fd201cf206b040c2024";
        let b = "bea2926ba33f12ef7bcdce4876efdf9e93cd47c9ba3053813958c5c76b3e2fc5";
        let h = "bf034e6833b9b0d4bbf37c24104eaaeb525e58ff84d12940714356bf6b51d6ed";
        let u = "7ac0b8df01f2398bfac1178fcf2c01ad65389db81bda21623a8298ab4d1bf72e";
        let out = format!(
            "pack {p} contains 2 errors: [blob {b}: read blob <data/bea2926b> from pack {p}: wrong data returned, hash is {h} unexpected pack id {u}]\n\
             restic repair packs {p}\n"
        );
        assert_eq!(parse_check_output(&out), (vec![p.to_string()], vec![b.to_string()]));
    }

    #[test]
    fn parses_several_packs_missing_blobs_and_copy_errors() {
        let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let out = format!(
            "pack {b} contains 1 errors: [blob {a}: x]\npack {a} contains 1 errors: [blob {a}: y]\n\
             restic repair packs {a} {b}\n\
             error for tree 8c6a2663:\n  tree {c}: file \"a\" blob {c} not found in index\n\
             Detected data corruption while saving blob {b}: hash mismatch\n"
        );
        assert_eq!(parse_check_output(&out), (vec![a.clone(), b.clone()], vec![a, b, c]));
    }

    #[test]
    fn clean_and_short_ids_parse_to_nothing() {
        let out = "pack 53f5fe71 contains 1 errors: [blob <data/e773884a>: x]\nno errors were found\n";
        assert_eq!(parse_check_output(out), (vec![], vec![]));
        // 65 hex digits is not an id
        let long = format!("pack {}f contains 1 errors", "a".repeat(64));
        assert_eq!(parse_check_output(&long), (vec![], vec![]));
    }

    #[test]
    fn exit_codes() {
        let r = |ran, clean| VerifyResult { ran, clean, ..Default::default() }.rc();
        assert_eq!((r(true, true), r(true, false), r(false, false)), (0, 1, 2));
    }
}
