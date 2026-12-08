//! `bak heal` (Rust-only): repair the local repository after `verify` found damaged data, losing only what no copy
//! can bring back, and say exactly which files that was.
//!
//! Under every tag lock (and `lock-remote` unless push already holds it), so no backup, push or maintenance runs:
//! 1. `verify`; clean means nothing to do.
//! 2. `restic find --blob/--tree <ids> --json`: which files (and directories) of which snapshots use each damaged blob.
//! 3. Each damaged pack is copied to `<state>/quarantine/<ts>/` (never deleted), then `restic repair packs` runs there
//!    (restic also saves its own `pack-<id>` copy into its cwd and refuses to overwrite one, hence a fresh dir). It
//!    salvages the intact blobs and drops the damaged ones from the index, for both failure modes.
//! 4. Source heal: affected files that still exist go into `restic backup --tag heal --force`. A new path group, so
//!    restic reads them and stores again every blob whose content is unchanged.
//! 5. Remote heal: for blobs still missing, the matching remote snapshot (same id, or `original` = the local id, as
//!    `restic copy` records it) has the files restored into the quarantine dir and backed up locally the same way.
//!    `restic copy` back is no use: it skips a snapshot that "was already copied" and so copies no blob.
//! 6. Structure `check`; if it still fails, `restic repair snapshots --forget` on the affected snapshots only: their
//!    still-missing files are emptied, and those are the lost ones.
//! 7. The `heal` snapshots are forgotten (no prune: the original snapshots reference the blobs), a final verify runs,
//!    and `<state>/heal-<ts>.log` plus one notification record the outcome.
use crate::ctx::{say, tail_lines, warn, Ctx};
use crate::verify;
use anyhow::{bail, Context, Result};
use boot_core::config::ALL_TAGS;
use boot_core::lock::lock_wait;
use boot_core::proc::{last_line, Io};
use boot_core::restic::Call;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct HealOpts {
    /// The caller (push) already holds `lock-remote`.
    pub hold_remote_lock: bool,
}

#[derive(Debug, Default, PartialEq)]
pub struct HealOutcome {
    /// The final verify found no damage.
    pub clean: bool,
    pub recovered_from_source: Vec<String>,
    pub recovered_from_remote: Vec<String>,
    /// Files (and directory listings, as `dir/`) whose content in the affected snapshots is gone.
    pub lost: Vec<String>,
    /// `<state>/heal-<ts>.log`, when there was anything to heal.
    pub log: Option<PathBuf>,
}

/// One hit of `restic find --blob/--tree --json` (restic 0.20):
/// `{"object_type":"blob","id":"<64hex>","path":"/x/a","parent_tree":"<64hex>","snapshot":"<64hex>","time":"..."}`
/// (`"tree"` hits have no `parent_tree`). `path` is the path inside the snapshot's tree.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct FindHit {
    #[serde(default)]
    pub object_type: String,
    pub id: String,
    pub path: String,
    pub snapshot: String,
}

/// `restic find ... --json` output; restic prints `[]` when nothing matches.
pub fn parse_find(stdout: &[u8]) -> Result<Vec<FindHit>> {
    let s = String::from_utf8_lossy(stdout);
    let s = s.trim();
    if s.is_empty() {
        bail!("no output");
    }
    serde_json::from_str(s).context("unparsable find output")
}

/// The parts of `restic snapshots --json` heal needs.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct SnapInfo {
    pub id: String,
    #[serde(default)]
    pub paths: Vec<String>,
    /// Set by `restic copy` (and `repair snapshots`): the id of the snapshot this one was made from.
    #[serde(default)]
    pub original: Option<String>,
}

pub fn parse_snapinfo(stdout: &[u8]) -> Result<Vec<SnapInfo>> {
    let s = String::from_utf8_lossy(stdout);
    let s = s.trim();
    if s.is_empty() {
        bail!("no output");
    }
    serde_json::from_str(s).context("unparsable snapshot listing")
}

/// `restic list blobs` ("data <id>" / "tree <id>" lines) -> the ids the index has.
pub fn parse_list_blobs(stdout: &[u8]) -> HashSet<String> {
    String::from_utf8_lossy(stdout).lines().filter_map(|l| l.split_whitespace().nth(1)).filter(|id| id.len() == 64).map(str::to_string).collect()
}

/// Where a path inside a snapshot's tree lives on disk. restic stores an absolute target as is (`/home/u/x/a`), a
/// relative one relative to the cwd of the backup (`src` -> `/src/a`) while `paths` holds the absolute target: the
/// tree path is matched against each target and each of its suffixes, the whole path first.
pub fn source_path(tree_path: &str, snap_paths: &[String]) -> Option<PathBuf> {
    for sp in snap_paths {
        let comps: Vec<&str> = sp.split('/').filter(|c| !c.is_empty()).collect();
        if !sp.starts_with('/') || comps.is_empty() {
            continue;
        }
        for i in 0..comps.len() {
            let prefix = format!("/{}", comps[i..].join("/"));
            let rest = match tree_path.strip_prefix(&prefix) {
                Some(r) if r.is_empty() || r.starts_with('/') => r,
                _ => continue,
            };
            return Some(PathBuf::from(format!("{}{rest}", sp.trim_end_matches('/'))));
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    File,
    Dir,
}

/// One damaged path (merged over every snapshot that has it).
#[derive(Debug)]
struct Affected {
    kind: Kind,
    tree_path: String,
    source: Option<PathBuf>,
    snapshots: BTreeSet<String>,
    blobs: BTreeSet<String>,
}

impl Affected {
    /// How it is reported: the file on disk when known, else its path in the snapshot; directories end in `/`.
    fn display(&self) -> String {
        let p = self.source.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| self.tree_path.clone());
        match self.kind {
            Kind::File => p,
            Kind::Dir => format!("{}/", p.trim_end_matches('/')),
        }
    }
    fn healed(&self, present: &HashSet<String>) -> bool {
        self.blobs.iter().all(|b| present.contains(b))
    }
}

/// Groups find hits by path; a hit whose snapshot is unknown keeps its tree path.
fn group_hits(hits: &[FindHit], snaps: &[SnapInfo]) -> BTreeMap<(Kind, String), Affected> {
    let mut out: BTreeMap<(Kind, String), Affected> = BTreeMap::new();
    for h in hits {
        let kind = if h.object_type == "tree" { Kind::Dir } else { Kind::File };
        let paths = snaps.iter().find(|s| s.id == h.snapshot).map(|s| s.paths.as_slice()).unwrap_or_default();
        let source = source_path(&h.path, paths);
        let key = (kind, source.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| h.path.clone()));
        let a = out.entry(key).or_insert_with(|| Affected {
            kind,
            tree_path: h.path.clone(),
            source,
            snapshots: BTreeSet::new(),
            blobs: BTreeSet::new(),
        });
        a.snapshots.insert(h.snapshot.clone());
        a.blobs.insert(h.id.clone());
    }
    out
}

/// The remote snapshot holding exactly the local snapshot `local_id`: the same id, or a copy of it.
fn remote_match<'a>(local_id: &str, remote: &'a [SnapInfo]) -> Option<&'a SnapInfo> {
    remote.iter().find(|r| r.id == local_id || r.original.as_deref() == Some(local_id))
}

fn mkdir_private(p: &Path) -> Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(p).with_context(|| format!("cannot create {}", p.display()))?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).with_context(|| format!("chmod {}", p.display()))
}

/// A new, empty `<state>/quarantine/<YYYYmmdd-HHMMSS>[-N]` (repair packs refuses to overwrite its own copies).
fn new_quarantine(ctx: &Ctx, ts: &str) -> Result<PathBuf> {
    let root = ctx.state("quarantine");
    mkdir_private(&root)?;
    for n in 0..100 {
        let p = if n == 0 { root.join(ts) } else { root.join(format!("{ts}-{n}")) };
        match std::fs::DirBuilder::new().mode(0o700).create(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("cannot create {}", p.display())),
        }
    }
    bail!("cannot create a new quarantine dir under {}", root.display())
}

fn wait_for(ctx: &Ctx, name: &str) -> Result<boot_core::lock::Lock> {
    let p = ctx.state(name);
    match lock_wait(&p, Duration::from_secs(ctx.cfg.heal_lock_wait)).with_context(|| format!("cannot lock {}", p.display()))? {
        Some(l) => Ok(l),
        None => bail!("{name} still held after {}s (BAK_HEAL_LOCK_WAIT)", ctx.cfg.heal_lock_wait),
    }
}

/// `restic find --<what> <ids> --json` on the local repo. A failed find (e.g. a damaged tree on the way) warns: those
/// blobs are then reported without their files.
fn find(ctx: &Ctx, what: &str, ids: &[String]) -> Vec<FindHit> {
    if ids.is_empty() {
        return Vec::new();
    }
    let mut args = vec!["find".to_string(), format!("--{what}")];
    args.extend(ids.iter().cloned());
    args.push("--json".to_string());
    let o = ctx.restic().run(Call::new(&ctx.local(), args).io(Io::Capture, Io::Capture));
    match (o.ok(), parse_find(&o.stdout)) {
        (true, Ok(h)) => h,
        (_, r) => {
            let why = r.err().map(|e| e.to_string()).unwrap_or_default();
            warn(&format!("heal: restic find --{what} failed ({}{why})", last_line(&o.stderr, 120)));
            Vec::new()
        }
    }
}

fn present_blobs(ctx: &Ctx) -> Result<HashSet<String>> {
    let o = ctx.restic().run(Call::new(&ctx.local(), ["list", "blobs"]).io(Io::Capture, Io::Capture));
    if !o.ok() {
        bail!("restic list blobs failed: {}", last_line(&o.stderr, 120));
    }
    Ok(parse_list_blobs(&o.stdout))
}

fn snapshots(ctx: &Ctx, repo: &str, extra: &[&str]) -> Result<Vec<SnapInfo>> {
    let mut args = vec!["--no-lock", "snapshots"];
    args.extend(extra);
    args.push("--json");
    let o = ctx.restic().run(Call::new(repo, args).timeout(Some(Duration::from_secs(600))).io(Io::Capture, Io::Capture));
    if !o.ok() {
        bail!("{}", last_line(&o.stderr, 120));
    }
    parse_snapinfo(&o.stdout)
}

/// `restic backup --tag heal --force --files-from-raw <list>` of `paths` into the local repo. rc 3 (some files
/// unreadable) still saved a snapshot; what it healed is judged by the index afterwards anyway.
fn heal_backup(ctx: &Ctx, qdir: &Path, name: &str, paths: &[PathBuf]) -> bool {
    use std::os::unix::ffi::OsStrExt;
    if paths.is_empty() {
        return false;
    }
    let list = qdir.join(name);
    let mut raw = Vec::new();
    for p in paths {
        raw.extend_from_slice(p.as_os_str().as_bytes());
        raw.push(0);
    }
    if let Err(e) = std::fs::write(&list, raw) {
        warn(&format!("heal: cannot write {} ({e})", list.display()));
        return false;
    }
    let list = list.to_string_lossy().into_owned();
    let args = ["backup", "--retry-lock", "5m", "--tag", "heal", "--host", ctx.cfg.host.as_str(), "--force", "--files-from-raw", &list];
    let o = ctx.restic().run(Call::new(&ctx.local(), args).merged());
    let _ = std::fs::remove_file(&list);
    if !(o.ok() || o.rc == 3) {
        warn(&format!("heal: backup of {} file(s) failed (rc={}): {}", paths.len(), o.rc, last_line(&o.stdout, 120)));
        return false;
    }
    true
}

/// Remote heal of `todo`'s files: restore them from the matching remote snapshots into the quarantine dir, then
/// `heal_backup` them. Best effort: any failure only warns. Returns whether something was backed up.
fn remote_heal(ctx: &mut Ctx, qdir: &Path, todo: &[&Affected]) -> bool {
    if ctx.remote.is_none() && !ctx.remote_cfg() {
        return false;
    }
    if !ctx.remote_online() {
        warn("heal: remote offline, cannot fetch missing data from it");
        return false;
    }
    let remote = ctx.remote.clone().unwrap_or_default();
    let rsnaps = match snapshots(ctx, &remote, &[]) {
        Ok(s) => s,
        Err(e) => {
            warn(&format!("heal: remote snapshot listing failed ({e})"));
            return false;
        }
    };
    // remote snapshot id -> tree paths to restore from it (one snapshot per affected path is enough)
    let mut plan: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for a in todo.iter().filter(|a| a.kind == Kind::File) {
        if let Some(r) = a.snapshots.iter().find_map(|s| remote_match(s, &rsnaps)) {
            plan.entry(r.id.clone()).or_default().insert(a.tree_path.clone());
        }
    }
    if plan.is_empty() {
        say("heal: the remote has none of the affected snapshots");
        return false;
    }
    let target = qdir.join("remote-restore");
    let mut restored = false;
    for (i, (rid, paths)) in plan.iter().enumerate() {
        let inc = qdir.join(format!("remote-include-{i}"));
        let body: String = paths.iter().map(|p| format!("{p}\n")).collect();
        if let Err(e) = std::fs::write(&inc, body) {
            warn(&format!("heal: cannot write {} ({e})", inc.display()));
            continue;
        }
        let mut args: Vec<String> = ["restore", "--retry-lock", "5m"].map(String::from).to_vec();
        args.extend(ctx.cfg.lim_args());
        args.extend([rid.clone(), "--target".into(), target.to_string_lossy().into_owned(), "--include-file".into()]);
        args.push(inc.to_string_lossy().into_owned());
        let o = ctx.restic().run(Call::new(&remote, args).merged());
        let _ = std::fs::remove_file(&inc);
        if o.ok() {
            restored = true;
        } else {
            warn(&format!("heal: restore from remote snapshot {} failed: {}", &rid[..rid.len().min(8)], last_line(&o.stdout, 120)));
        }
    }
    let done = restored && heal_backup(ctx, qdir, "remote-files", std::slice::from_ref(&target));
    // a plain copy of private files (as are the path lists): the quarantine keeps only the damaged packs
    let _ = std::fs::remove_dir_all(&target);
    done
}

/// Forgets every local `heal` snapshot (no prune). restic refuses `forget --tag heal` without a policy, so by id.
fn forget_heal_snapshots(ctx: &Ctx) {
    let ids: Vec<String> = match snapshots(ctx, &ctx.local(), &["--tag", "heal"]) {
        Ok(s) => s.into_iter().map(|s| s.id).collect(),
        Err(e) => {
            warn(&format!("heal: cannot list the heal snapshots ({e})"));
            return;
        }
    };
    if ids.is_empty() {
        return;
    }
    let mut args = vec!["forget".to_string(), "--retry-lock".into(), "5m".into()];
    args.extend(ids);
    let o = ctx.restic().run(Call::new(&ctx.local(), args).merged());
    if !o.ok() {
        warn(&format!("heal: forgetting the heal snapshots failed: {}", last_line(&o.stdout, 120)));
    }
}

/// Runs the whole heal (see the module doc). Err when it could not run at all (lock wait timed out, verify could
/// not run, repair packs failed): the caller reports it.
pub fn run(ctx: &mut Ctx, opts: &HealOpts) -> Result<HealOutcome> {
    let mut locks = Vec::new();
    if !opts.hold_remote_lock {
        locks.push(wait_for(ctx, "lock-remote")?);
    }
    for t in ALL_TAGS {
        locks.push(wait_for(ctx, &format!("lock-{t}"))?);
    }
    let v = verify::run(ctx);
    if !v.ran {
        bail!("verify could not run: {}", last_line(v.output_tail.as_bytes(), 200));
    }
    if v.clean {
        return Ok(HealOutcome { clean: true, ..Default::default() });
    }
    let out = heal_damage(ctx, &v);
    drop(locks);
    out
}

fn heal_damage(ctx: &mut Ctx, v: &verify::VerifyResult) -> Result<HealOutcome> {
    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let mut log: Vec<String> = vec![format!("bak heal {ts}")];
    for p in &v.damaged_packs {
        log.push(format!("pack {p}"));
    }
    for b in &v.damaged_blobs {
        log.push(format!("blob {b}"));
    }
    // 2. which files use the damaged blobs (data first; what is left can only be a tree)
    let local_snaps = snapshots(ctx, &ctx.local(), &[]).unwrap_or_else(|e| {
        warn(&format!("heal: local snapshot listing failed ({e}); paths are reported as stored"));
        Vec::new()
    });
    let mut hits = find(ctx, "blob", &v.damaged_blobs);
    let found: HashSet<&str> = hits.iter().map(|h| h.id.as_str()).collect();
    let rest: Vec<String> = v.damaged_blobs.iter().filter(|b| !found.contains(b.as_str())).cloned().collect();
    hits.extend(find(ctx, "tree", &rest));

    // 3. quarantine and repair the packs
    let qdir = new_quarantine(ctx, &ts)?;
    log.push(format!("quarantine {}", qdir.display()));
    say(&format!("heal: {} damaged pack(s), {} damaged blob(s); quarantine {}", v.damaged_packs.len(), v.damaged_blobs.len(), qdir.display()));
    for p in &v.damaged_packs {
        let src = ctx.cfg.local_repo.join("data").join(&p[..2]).join(p);
        if let Err(e) = std::fs::copy(&src, qdir.join(p)) {
            warn(&format!("heal: cannot quarantine {} ({e})", src.display()));
        }
    }
    if !v.damaged_packs.is_empty() {
        let mut args = vec!["repair".to_string(), "packs".into(), "--retry-lock".into(), "5m".into()];
        args.extend(v.damaged_packs.iter().cloned());
        let o = ctx.restic().run(Call::new(&ctx.local(), args).current_dir(&qdir).merged());
        if !o.ok() {
            eprintln!("{}", tail_lines(&o.stdout, 10));
            bail!("restic repair packs failed (rc={}); damaged packs are in {}", o.rc, qdir.display());
        }
    }

    // blobs the read-data pass could not name one by one (a pack unreadable as a whole) are now missing from the
    // index: the structure check names them, find maps them to files (their trees are intact, or they would be here)
    let mut damaged: BTreeSet<String> = v.damaged_blobs.iter().cloned().collect();
    let check = ctx.restic().run(Call::new(&ctx.local(), ["check", "--retry-lock", "5m"]).merged().low_priority());
    let extra: Vec<String> = verify::parse_check_output(&String::from_utf8_lossy(&check.stdout)).1.into_iter().filter(|b| !damaged.contains(b)).collect();
    if !extra.is_empty() {
        let mut more = find(ctx, "blob", &extra);
        let found: HashSet<&str> = more.iter().map(|h| h.id.as_str()).collect();
        let rest: Vec<String> = extra.iter().filter(|b| !found.contains(b.as_str())).cloned().collect();
        more.extend(find(ctx, "tree", &rest));
        hits.extend(more);
        for b in &extra {
            log.push(format!("blob {b} (missing after repair)"));
        }
        damaged.extend(extra);
    }
    let affected = group_hits(&hits, &local_snaps);
    let found: HashSet<&str> = hits.iter().map(|h| h.id.as_str()).collect();
    let orphans: Vec<&String> = damaged.iter().filter(|b| !found.contains(b.as_str())).collect();

    // 4. source heal
    let mut present = present_blobs(ctx)?;
    let unhealed = |present: &HashSet<String>| -> Vec<&Affected> { affected.values().filter(|a| !a.healed(present)).collect() };
    let from_source: Vec<PathBuf> = unhealed(&present)
        .iter()
        .filter(|a| a.kind == Kind::File)
        .filter_map(|a| a.source.clone())
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
        .collect();
    let before: BTreeSet<String> = unhealed(&present).iter().map(|a| a.display()).collect();
    if heal_backup(ctx, &qdir, "source-files", &from_source) {
        present = present_blobs(ctx)?;
    }
    let after_source: BTreeSet<String> = unhealed(&present).iter().map(|a| a.display()).collect();
    let recovered_from_source: Vec<String> = before.difference(&after_source).cloned().collect();

    // 5. remote heal
    let mut recovered_from_remote = Vec::new();
    let todo = unhealed(&present);
    if !todo.is_empty() && ctx.cfg.heal_remote && remote_heal(ctx, &qdir, &todo) {
        present = present_blobs(ctx)?;
        let after: BTreeSet<String> = unhealed(&present).iter().map(|a| a.display()).collect();
        recovered_from_remote = after_source.difference(&after).cloned().collect();
    }

    // 6. what is still missing is lost: drop it from the affected snapshots only
    let still = unhealed(&present);
    let mut lost: Vec<String> = Vec::new();
    for a in &still {
        let why = match (a.kind, &a.source) {
            (Kind::Dir, _) => "directory listing",
            (Kind::File, Some(p)) if std::fs::symlink_metadata(p).is_ok() => "source changed since the snapshot",
            _ => "source gone",
        };
        log.push(format!("lost {} ({why}; snapshots {})", a.display(), short_ids(&a.snapshots)));
        lost.push(a.display());
    }
    for b in orphans.iter().filter(|b| !present.contains(b.as_str())) {
        log.push(format!("lost blob {b} (no snapshot path found)"));
        lost.push(format!("blob {b}"));
    }
    let check = ctx.restic().run(Call::new(&ctx.local(), ["check", "--retry-lock", "5m"]).merged().low_priority());
    if !check.ok() {
        let snaps: BTreeSet<String> = still.iter().flat_map(|a| a.snapshots.iter().cloned()).collect();
        if snaps.is_empty() {
            warn("heal: the structure check still fails, but no affected snapshot is left to repair");
            eprintln!("{}", tail_lines(&check.stdout, 10));
        } else {
            let mut args = vec!["repair".to_string(), "snapshots".into(), "--retry-lock".into(), "5m".into(), "--forget".into()];
            args.extend(snaps.iter().cloned());
            let o = ctx.restic().run(Call::new(&ctx.local(), args).merged());
            log.push(format!("repaired snapshots {} (rc={})", short_ids(&snaps), o.rc));
            if !o.ok() {
                warn(&format!("heal: restic repair snapshots failed: {}", last_line(&o.stdout, 120)));
            }
        }
    }

    // 7. cleanup, final verify, report
    forget_heal_snapshots(ctx);
    let fin = verify::run(ctx);
    let clean = fin.ran && fin.clean;
    for f in &recovered_from_source {
        log.push(format!("recovered_from_source {f}"));
    }
    for f in &recovered_from_remote {
        log.push(format!("recovered_from_remote {f}"));
    }
    log.push(format!("final verify: {}", if clean { "clean" } else { "NOT clean" }));
    let log_path = ctx.state(&format!("heal-{ts}.log"));
    if let Err(e) = std::fs::write(&log_path, log.iter().map(|l| format!("{l}\n")).collect::<String>()) {
        warn(&format!("heal: cannot write {} ({e})", log_path.display()));
    }
    let outcome = HealOutcome { clean, recovered_from_source, recovered_from_remote, lost, log: Some(log_path) };
    report(ctx, &outcome);
    Ok(outcome)
}

fn short_ids(ids: &BTreeSet<String>) -> String {
    ids.iter().map(|i| &i[..i.len().min(8)]).collect::<Vec<_>>().join(",")
}

/// stdout summary plus one notification.
fn report(ctx: &Ctx, o: &HealOutcome) {
    let log = o.log.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
    for f in &o.recovered_from_source {
        say(&format!("heal: recovered from source: {f}"));
    }
    for f in &o.recovered_from_remote {
        say(&format!("heal: recovered from remote: {f}"));
    }
    for f in &o.lost {
        say(&format!("heal: LOST: {f}"));
    }
    let (summary, body) = if !o.lost.is_empty() {
        let mut names: Vec<&str> = o.lost.iter().take(5).map(String::as_str).collect();
        if o.lost.len() > 5 {
            names.push("...");
        }
        (format!("bak: lost {} file(s) to damaged backup data", o.lost.len()), format!("See {log}\n{}", names.join("\n")))
    } else if !o.clean {
        ("bak: damaged backup data could not be fully healed".to_string(), format!("See {log}"))
    } else {
        ("bak: healed damaged backup data".to_string(), format!("Nothing was lost. See {log}"))
    };
    say(&format!("heal: {}", if o.clean { "the local repository checks clean" } else { "the local repository is STILL damaged" }));
    say(&format!("heal: log {log}"));
    (ctx.hooks.notify)(&summary, &body);
}

/// `bak heal` -> 0 clean (nothing to do, or healed without loss), 1 healed with losses or still damaged, 2 could not
/// run.
pub fn cmd_heal(ctx: &mut Ctx) -> Result<i32> {
    if let Err(e) = ctx.setup_password() {
        warn(&format!("heal: {e:#}"));
        return Ok(2);
    }
    if !ctx.cfg.local_repo.is_dir() {
        say("heal: no local repository yet, nothing to heal");
        return Ok(0);
    }
    let o = match run(ctx, &HealOpts { hold_remote_lock: false }) {
        Ok(o) => o,
        Err(e) => {
            warn(&format!("heal: {e:#}"));
            (ctx.hooks.notify)("bak: heal could not run", &format!("{e:#}"));
            return Ok(2);
        }
    };
    if o.log.is_none() {
        say("heal: nothing to heal, the local repository checks clean");
    }
    Ok(if o.clean && o.lost.is_empty() { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn find_json_of_restic_0_20() {
        let j = br#"[{"object_type":"blob","id":"f696aabf58dc1b2b4840b86236862748e9a29978858d4cf31af1c1de6b0f081e","path":"/src/a","parent_tree":"8c6a2663cd5705914e357b4cf651848c7207f44fbf0c1b9ce520645d8d9b59a2","snapshot":"6e12fb02d7be6b15fd42643e252fef1138134ed95acd252a7d5c0a607696306e","time":"2026-12-09T03:55:50.542672385+06:00"},{"object_type":"tree","id":"f93886c6791ac8ec972cf86fc20083794fa622085118d32c25015f6180bb81d4","path":"/x/src/d","snapshot":"7ee8604bc689b7c632968dfe4171706a1bb2c6703048a047d52840962f5448f5","time":"2026-12-09T03:57:38+06:00"}]"#;
        let h = parse_find(j).unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!((h[0].object_type.as_str(), h[0].path.as_str()), ("blob", "/src/a"));
        assert!(h[0].snapshot.starts_with("6e12fb02"));
        assert_eq!(h[1].object_type, "tree");
        assert!(parse_find(b"[]\n").unwrap().is_empty());
        assert!(parse_find(b"").is_err());
    }

    #[test]
    fn snapinfo_and_list_blobs() {
        let j = br#"[{"time":"t","tree":"x","paths":["/a/src"],"hostname":"h","id":"aa","original":"bb"},{"id":"cc"}]"#;
        let s = parse_snapinfo(j).unwrap();
        assert_eq!(s[0].original.as_deref(), Some("bb"));
        assert_eq!(s[1].paths, Vec::<String>::new());
        let b = parse_list_blobs(format!("data {}\ntree {}\njunk\n", "a".repeat(64), "b".repeat(64)).as_bytes());
        assert!(b.contains(&"a".repeat(64)) && b.contains(&"b".repeat(64)) && b.len() == 2);
    }

    #[test]
    fn tree_paths_map_back_to_disk() {
        // absolute target: stored as is
        assert_eq!(source_path("/home/u/w/a.txt", &s(&["/home/u/w"])), Some(PathBuf::from("/home/u/w/a.txt")));
        // relative target `src` backed up from /tmp/x: stored as /src/...
        assert_eq!(source_path("/src/d/c", &s(&["/tmp/x/src"])), Some(PathBuf::from("/tmp/x/src/d/c")));
        assert_eq!(source_path("/src", &s(&["/tmp/x/src"])), Some(PathBuf::from("/tmp/x/src")));
        // a file given directly as the target
        assert_eq!(source_path("/h/f", &s(&["/h/f"])), Some(PathBuf::from("/h/f")));
        // the right one of several targets; no partial-component matches
        assert_eq!(source_path("/b/x", &s(&["/r/a", "/r/b"])), Some(PathBuf::from("/r/b/x")));
        assert_eq!(source_path("/srcx/a", &s(&["/tmp/src"])), None);
        assert_eq!(source_path("/a", &s(&["relative", "/"])), None);
    }

    #[test]
    fn hits_group_by_path_over_snapshots() {
        let snaps = vec![
            SnapInfo { id: "s1".into(), paths: s(&["/w"]), original: None },
            SnapInfo { id: "s2".into(), paths: s(&["/w"]), original: None },
        ];
        let hit = |t: &str, id: &str, p: &str, sn: &str| FindHit { object_type: t.into(), id: id.into(), path: p.into(), snapshot: sn.into() };
        let hits = vec![hit("blob", "b1", "/w/a", "s1"), hit("blob", "b1", "/w/a", "s2"), hit("blob", "b2", "/w/a", "s2"), hit("tree", "t1", "/w/d", "s1"), hit("blob", "b3", "/z", "gone")];
        let g = group_hits(&hits, &snaps);
        assert_eq!(g.len(), 3);
        let a = &g[&(Kind::File, "/w/a".to_string())];
        assert_eq!(a.snapshots.len(), 2);
        assert_eq!(a.blobs.len(), 2);
        assert_eq!(g[&(Kind::Dir, "/w/d".to_string())].display(), "/w/d/");
        assert_eq!(g[&(Kind::File, "/z".to_string())].source, None);
        let present: HashSet<String> = ["b1".to_string()].into();
        assert!(!a.healed(&present));
        assert!(a.healed(&["b1".to_string(), "b2".to_string()].into()));
    }

    #[test]
    fn remote_snapshot_matches_by_id_or_original() {
        let r = vec![
            SnapInfo { id: "r1".into(), paths: vec![], original: Some("l1".into()) },
            SnapInfo { id: "l2".into(), paths: vec![], original: None },
        ];
        assert_eq!(remote_match("l1", &r).map(|x| x.id.as_str()), Some("r1"));
        assert_eq!(remote_match("l2", &r).map(|x| x.id.as_str()), Some("l2"));
        assert!(remote_match("l3", &r).is_none());
    }

    #[test]
    fn quarantine_dirs_are_new_and_private() {
        let d = tempfile::tempdir().unwrap();
        let env = boot_core::config::Env::from_map([("HOME".to_string(), "/h".to_string()), ("BAK_STATE_DIR".to_string(), d.path().to_string_lossy().into_owned())].into());
        let ctx = Ctx::new(boot_core::config::Config::new(env, String::new), crate::ctx::Hooks::real());
        let a = new_quarantine(&ctx, "20261209-120000").unwrap();
        let b = new_quarantine(&ctx, "20261209-120000").unwrap();
        assert_ne!(a, b);
        assert!(b.ends_with("20261209-120000-1"));
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(&a).unwrap().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(d.path().join("quarantine")).unwrap().mode() & 0o777, 0o700);
    }
}
