//! push state machine against a stub restic (BAK_RESTIC) in a temp dir; host hooks replaced (no network, no
//! notifications, no sleeping).
use super::*;
use crate::ctx::{Ctx, Hooks};
use boot_core::config::{Config, Env};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, UNIX_EPOCH};

const STUB: &str = r#"#!/bin/sh
D='@D@'
LOCAL='@LOCAL@'
echo "$RESTIC_REPOSITORY|${RESTIC_FROM_REPOSITORY:-}|$*" >>"$D/calls.log"
sub=$1; [ "$sub" = --no-lock ] && sub=$2
tag=$(printf '%s\n' "$@" | sed -n '/^--tag$/{n;p;}')
case $sub in
snapshots)
  [ ! -f "$D/fail-snapshots" ] || { echo "Fatal: unable to open repository" >&2; exit 1; }
  case " $* " in
    *" --latest "*) [ ! -f "$D/fail-latest" ] || { echo "Fatal: latest" >&2; exit 1; }; f=$D/latest-$tag.json ;;
    *) f=$D/snaps-${tag:-all}.json ;;
  esac
  if [ -f "$f" ]; then cat "$f"; else echo '[]'; fi ;;
copy)
  n=$(cat "$D/copy-n" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" >"$D/copy-n"
  if [ "$n" -le "$(cat "$D/copy-fails" 2>/dev/null || echo 0)" ]; then
    if [ -f "$D/copy-err" ]; then cat "$D/copy-err" >&2; else echo "copy failed" >&2; fi; exit 1; fi ;;
cat)
  if [ "$RESTIC_REPOSITORY" = "$LOCAL" ]; then p=$(cat "$D/poly-local" 2>/dev/null)
  else
    if [ -f "$D/remote-missing" ]; then echo "Fatal: unable to open config file: Stat: stat /x/config: no such file or directory" >&2
      echo "Is there a repository at the following location?" >&2; exit 1; fi
    p=$(cat "$D/poly-remote" 2>/dev/null)
  fi
  printf '{\n  "version": 2,\n  "id": "x",\n  "chunker_polynomial": "%s"\n}\n' "${p:-3da3358b4dc173}" ;;
init) rm -f "$D/remote-missing" ;;
forget) [ ! -f "$D/fail-forget" ] || { echo "forget: boom" >&2; exit 1; } ;;
esac
exit 0
"#;

pub(crate) fn id(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

fn snaps_json(ids: &[String]) -> String {
    let items: Vec<String> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| format!(r#"{{"time":"2026-12-0{}T00:00:00Z","tags":["t"],"id":"{id}","short_id":"{}"}}"#, i + 1, &id[..8]))
        .collect();
    format!("[{}]", items.join(","))
}

struct Fx {
    _tmp: tempfile::TempDir,
    d: PathBuf,
    state: PathBuf,
    online: Rc<Cell<bool>>,
    in_vm: Rc<Cell<bool>>,
    notes: Rc<RefCell<Vec<String>>>,
    sleeps: Rc<RefCell<Vec<u64>>>,
    extra: Vec<(String, String)>,
}

impl Fx {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let d = root.join("stub");
        for p in ["stub", "home", "state", "local", "tokens"] {
            std::fs::create_dir_all(root.join(p)).unwrap();
        }
        let script = STUB.replace("@D@", d.to_str().unwrap()).replace("@LOCAL@", root.join("local").to_str().unwrap());
        let restic = d.join("restic");
        std::fs::write(&restic, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&restic, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(root.join("pw"), "test-pw\n").unwrap();
        Fx {
            d,
            state: root.join("state"),
            _tmp: tmp,
            online: Rc::new(Cell::new(true)),
            in_vm: Rc::new(Cell::new(false)),
            notes: Rc::default(),
            sleeps: Rc::default(),
            extra: Vec::new(),
        }
    }

    fn root(&self) -> PathBuf {
        self.d.parent().unwrap().to_path_buf()
    }

    fn set(&mut self, k: &str, v: &str) -> &mut Self {
        self.extra.push((k.into(), v.into()));
        self
    }

    fn file(&self, name: &str, content: &str) {
        std::fs::write(self.d.join(name), content).unwrap();
    }

    fn tag_snaps(&self, tag: &str, ids: &[String], latest: &str) {
        self.file(&format!("snaps-{tag}.json"), &snaps_json(ids));
        self.file(&format!("latest-{tag}.json"), &snaps_json(&[latest.to_string()]));
    }

    fn ctx(&self) -> Ctx {
        let r = self.root();
        let mut m: HashMap<String, String> = [
            ("HOME", r.join("home")),
            ("BAK_STATE_DIR", r.join("state")),
            ("BAK_LOCAL_REPO", r.join("local")),
            ("BAK_REPOSITORY", r.join("remote")),
            ("BAK_TOKENS_DIR", r.join("tokens")),
            ("BAK_RESTIC", self.d.join("restic")),
            ("RESTIC_PASSWORD_FILE", r.join("pw")),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string_lossy().into_owned()))
        .collect();
        m.insert("BAK_PUSH_BACKOFF".into(), "30".into());
        // the verify gate has its own tests; elsewhere the stub would have to answer `check`
        m.insert("BAK_VERIFY".into(), "0".into());
        m.extend(self.extra.iter().cloned());
        let cfg = Config::new(Env::from_map(m), || "testhost".into());
        let (online, vm, notes, sleeps) = (self.online.clone(), self.in_vm.clone(), self.notes.clone(), self.sleeps.clone());
        let hooks = Hooks {
            in_vm: Box::new(move || vm.get()),
            online: Box::new(move |_, _| online.get()),
            notify: Box::new(move |s, b| notes.borrow_mut().push(format!("{s} | {b}"))),
            sleep: Box::new(move |d| sleeps.borrow_mut().push(d.as_secs())),
        };
        Ctx::new(cfg, hooks)
    }

    fn ready_ctx(&self) -> Ctx {
        let mut c = self.ctx();
        c.setup_password().unwrap();
        assert!(c.remote_cfg());
        c
    }

    fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.d.join("calls.log")).unwrap_or_default().lines().map(str::to_string).collect()
    }

    fn copies(&self) -> Vec<String> {
        self.calls().into_iter().filter(|l| l.contains("|copy ")).collect()
    }

    fn pushed(&self) -> String {
        std::fs::read_to_string(self.state.join("pushed.ids")).unwrap_or_default()
    }
}

#[test]
fn push_tag_ok_copies_latest_and_marks_listed_ids() {
    let fx = Fx::new();
    let (a, b, c) = (id('a'), id('b'), id('c'));
    fx.tag_snaps("works", &[a.clone(), b.clone(), c.clone()], &c);
    let ctx = fx.ready_ctx();
    assert_eq!(push_tag(&ctx, "works", None), OK);
    let copies = fx.copies();
    assert_eq!(copies.len(), 1);
    let r = fx.root();
    assert_eq!(
        copies[0],
        format!("{}|{}|copy --retry-lock 5m --limit-upload 2048 {c}", r.join("remote").display(), r.join("local").display())
    );
    assert_eq!(fx.pushed(), format!("{a}\n{b}\n{c}\n"));
    assert!(fx.sleeps.borrow().is_empty());
}

#[test]
fn only_latest_is_copied_and_only_ids_up_to_it_are_marked() {
    let fx = Fx::new();
    let (a, b, c, z) = (id('a'), id('b'), id('c'), id('0'));
    std::fs::write(fx.state.join("pushed.ids"), format!("{z}\n{a}\n")).unwrap();
    // c was made after the latest-id read: listed but newer than the latest that gets copied
    fx.tag_snaps("tabs", &[a.clone(), b.clone(), c.clone()], &b);
    let ctx = fx.ready_ctx();
    assert_eq!(push_tag(&ctx, "tabs", None), OK);
    assert!(fx.copies()[0].ends_with(&format!(" {b}")));
    assert_eq!(fx.pushed(), format!("{z}\n{a}\n{b}\n"), "sorted, unique, c stays pending");
}

#[test]
fn fail_then_ok_backs_off() {
    let mut fx = Fx::new();
    fx.set("BAK_LIMIT_UPLOAD", "0");
    fx.tag_snaps("media", &[id('a')], &id('a'));
    fx.file("copy-fails", "2");
    let ctx = fx.ready_ctx();
    assert_eq!(push_tag(&ctx, "media", None), OK);
    assert_eq!(fx.copies().len(), 3);
    assert!(fx.copies()[0].ends_with(&format!("|copy --retry-lock 5m {}", id('a'))), "no --limit-upload when 0");
    assert_eq!(*fx.sleeps.borrow(), vec![30, 60]);
    assert_eq!(fx.pushed(), format!("{}\n", id('a')));
}

#[test]
fn gives_up_after_retries() {
    let fx = Fx::new();
    fx.tag_snaps("media", &[id('a')], &id('a'));
    fx.file("copy-fails", "9");
    let ctx = fx.ready_ctx();
    assert_eq!(push_tag(&ctx, "media", None), FAILED);
    assert_eq!(fx.copies().len(), 3);
    assert_eq!(fx.pushed(), "");
}

#[test]
fn offline_mid_way_is_rc2_without_retry() {
    let fx = Fx::new();
    fx.tag_snaps("works", &[id('a')], &id('a'));
    fx.file("copy-fails", "1");
    let ctx = fx.ready_ctx();
    fx.online.set(false);
    assert_eq!(push_tag(&ctx, "works", None), OFFLINE);
    assert_eq!(fx.copies().len(), 1);
    assert!(fx.sleeps.borrow().is_empty());
    assert_eq!(fx.pushed(), "");
}

#[test]
fn listing_failed_is_rc3_and_never_empty() {
    let fx = Fx::new();
    fx.tag_snaps("works", &[id('a')], &id('a'));
    fx.file("fail-snapshots", "");
    let ctx = fx.ready_ctx();
    assert_eq!(push_tag(&ctx, "works", None), LISTING_FAILED);
    std::fs::remove_file(fx.d.join("fail-snapshots")).unwrap();
    fx.file("fail-latest", "");
    assert_eq!(push_tag(&ctx, "works", None), LISTING_FAILED);
    // unparsable output with rc 0 is a failed listing too, not "no snapshots"
    std::fs::remove_file(fx.d.join("fail-latest")).unwrap();
    fx.file("snaps-works.json", "garbage");
    assert_eq!(push_tag(&ctx, "works", None), LISTING_FAILED);
    assert!(fx.copies().is_empty());
    // a tag with no snapshots at all is fine
    assert_eq!(push_tag(&ctx, "home", None), OK);
}

#[test]
fn mark_pushed_merges_sorted_unique() {
    assert_eq!(merge_ids("b\na\n", &["c".into(), "a".into()]), "a\nb\nc\n");
    assert_eq!(merge_ids("", &["x".into()]), "x\n");
}

#[test]
fn cmd_push_full_run_writes_state() {
    let fx = Fx::new();
    fx.tag_snaps("learnings", &[id('1')], &id('1'));
    fx.tag_snaps("home", &[id('2')], &id('2'));
    fx.file("snaps-all.json", &snaps_json(&[id('1'), id('2')]));
    std::fs::write(fx.state.join("push-alert.ts"), "1\n").unwrap();
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 0);
    let copies = fx.copies();
    assert_eq!(copies.len(), 2);
    assert!(copies[0].ends_with(&id('1')) && copies[1].ends_with(&id('2')), "push order: learnings before home");
    for f in ["last-push.ts", "push-first-attempt.ts", "push-last-attempt.ts", "lock-remote"] {
        assert!(fx.state.join(f).exists(), "{f}");
    }
    assert!(!fx.state.join("push-alert.ts").exists());
    let ts = std::fs::read_to_string(fx.state.join("last-push.ts")).unwrap();
    assert!(ts.ends_with('\n') && ts.trim().parse::<i64>().unwrap() > 1_700_000_000);
    assert_eq!(fx.pushed(), format!("{}\n{}\n", id('1'), id('2')));
    // every tag was forgotten locally with its keep_for, no prune
    let forgets: Vec<String> = fx.calls().into_iter().filter(|l| l.contains("|forget ")).collect();
    assert_eq!(forgets.len(), 9);
    assert!(forgets[1].ends_with("forget --retry-lock 2m --group-by host,tags --tag tabs --keep-hourly 24 --keep-daily 7"));
    assert!(fx.notes.borrow().is_empty());
}

#[test]
fn cmd_push_first_attempt_is_kept() {
    let fx = Fx::new();
    std::fs::write(fx.state.join("push-first-attempt.ts"), "123\n").unwrap();
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 0);
    assert_eq!(std::fs::read_to_string(fx.state.join("push-first-attempt.ts")).unwrap(), "123\n");
}

#[test]
fn listing_failure_fails_the_push_but_other_tags_go() {
    let fx = Fx::new();
    fx.tag_snaps("learnings", &[id('1')], &id('1'));
    fx.file("latest-tabs.json", "nope");
    fx.file("snaps-tabs.json", &snaps_json(&[id('3')]));
    fx.tag_snaps("home", &[id('2')], &id('2'));
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 1);
    assert_eq!(fx.copies().len(), 2);
    assert!(!fx.state.join("last-push.ts").exists());
}

#[test]
fn offline_tag_stops_the_push_with_rc0() {
    let fx = Fx::new();
    fx.tag_snaps("learnings", &[id('1')], &id('1'));
    fx.tag_snaps("home", &[id('2')], &id('2'));
    fx.file("copy-fails", "1");
    let mut ctx = fx.ctx();
    let online = fx.online.clone();
    // online for the up-front probe, gone by the time the first copy fails
    ctx.hooks.online = Box::new(move |_, _| {
        let was = online.get();
        online.set(false);
        was
    });
    assert_eq!(cmd_push(&mut ctx).unwrap(), 0);
    assert_eq!(fx.copies().len(), 1, "home is not attempted");
    assert!(!fx.state.join("last-push.ts").exists());
}

#[test]
fn chunker_mismatch_refuses_and_override_continues() {
    let mut fx = Fx::new();
    fx.tag_snaps("works", &[id('a')], &id('a'));
    fx.file("poly-local", "aaaa");
    fx.file("poly-remote", "bbbb");
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 1);
    assert!(fx.copies().is_empty());
    assert!(!fx.calls().iter().any(|l| l.contains("|forget ")));
    drop(ctx); // releases lock-remote
    fx.set("BAK_PUSH_ALLOW_REUPLOAD", "1");
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 0);
    assert_eq!(fx.copies().len(), 1);
}

#[test]
fn held_lock_exits_0_without_restic() {
    let fx = Fx::new();
    fx.tag_snaps("works", &[id('a')], &id('a'));
    let _held = boot_core::lock::try_lock(&fx.state.join("lock-remote")).unwrap().unwrap();
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 0);
    assert!(fx.calls().is_empty());
    assert!(!fx.state.join("push-last-attempt.ts").exists());
}

#[test]
fn vm_refuses_with_rc1_and_override() {
    let fx = Fx::new();
    fx.in_vm.set(true);
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 1);
    assert!(fx.calls().is_empty());
    drop(ctx);
    let mut fx = fx;
    fx.set("BACKUP_PUSH_IN_VM", "1");
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 0);
}

#[test]
fn offline_at_start_only_stamps_the_attempt() {
    let fx = Fx::new();
    fx.tag_snaps("works", &[id('a')], &id('a'));
    fx.online.set(false);
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 0);
    assert!(fx.state.join("push-last-attempt.ts").exists());
    assert!(fx.copies().is_empty());
}

#[test]
fn missing_remote_is_initialised_from_local_params() {
    let fx = Fx::new();
    fx.file("remote-missing", "");
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 0);
    let r = fx.root();
    let want = format!("{}|{}|init --copy-chunker-params", r.join("remote").display(), r.join("local").display());
    assert!(fx.calls().contains(&want), "{:?}", fx.calls());
}

#[test]
fn no_local_repo_or_no_remote_is_rc0() {
    let fx = Fx::new();
    std::fs::remove_dir(fx.root().join("local")).unwrap();
    assert_eq!(cmd_push(&mut fx.ctx()).unwrap(), 0);
    let mut fx = Fx::new();
    fx.set("BAK_REPOSITORY", "");
    assert_eq!(cmd_push(&mut fx.ctx()).unwrap(), 0);
    assert!(fx.calls().is_empty());
}

#[test]
fn missing_password_dies() {
    let mut fx = Fx::new();
    fx.set("RESTIC_PASSWORD_FILE", "");
    let err = cmd_push(&mut fx.ctx()).unwrap_err().to_string();
    assert!(err.starts_with("missing ") && err.ends_with("/.restic_password (token-set restic_password)"), "{err}");
}

#[test]
fn push_alert_after_24h_at_most_every_6h() {
    let fx = Fx::new();
    fx.file("snaps-all.json", &snaps_json(&[id('a'), id('b')]));
    std::fs::write(fx.state.join("pushed.ids"), format!("{}\n", id('a'))).unwrap();
    let ctx = fx.ready_ctx();
    std::fs::write(fx.state.join("last-push.ts"), format!("{}\n", crate::ctx::now() - 3600)).unwrap();
    push_alert_check(&ctx);
    assert!(fx.notes.borrow().is_empty(), "too early");
    std::fs::write(fx.state.join("last-push.ts"), format!("{}\n", crate::ctx::now() - 25 * 3600)).unwrap();
    push_alert_check(&ctx);
    assert_eq!(
        *fx.notes.borrow(),
        vec!["bak: not pushed for 25h | 1 local snapshot(s) are not in R2 yet. Local backups are fine. See: bak status"]
    );
    assert!(fx.state.join("push-alert.ts").exists());
    push_alert_check(&ctx);
    assert_eq!(fx.notes.borrow().len(), 1, "rate limited to once per 6 h");
    // everything pushed: no alert
    std::fs::write(fx.state.join("pushed.ids"), format!("{}\n{}\n", id('a'), id('b'))).unwrap();
    std::fs::remove_file(fx.state.join("push-alert.ts")).unwrap();
    push_alert_check(&ctx);
    assert_eq!(fx.notes.borrow().len(), 1);
}


impl Fx {
    /// A stub bash bak: logs "args|BAK_SH_FALLBACK" and exits with the rc in `bak-sh-rc` (default 0).
    fn with_bak_sh(&mut self) -> &mut Self {
        let sh = self.d.join("bak-sh");
        let d = self.d.display().to_string();
        std::fs::write(
            &sh,
            format!("#!/bin/sh\necho \"$*|${{BAK_SH_FALLBACK:-}}\" >>'{d}/bak-sh.log'\nexit $(cat '{d}/bak-sh-rc' 2>/dev/null || echo 0)\n"),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sh = sh.to_string_lossy().into_owned();
        self.set("BAK_SH", &sh)
    }

    fn bak_sh_calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.d.join("bak-sh.log")).unwrap_or_default().lines().map(str::to_string).collect()
    }
}

#[test]
fn remote_size_refresh_runs_bash_only_when_stale() {
    let mut fx = Fx::new();
    fx.with_bak_sh();
    let ctx = fx.ready_ctx();
    // no cache yet: stale
    assert_eq!(remote_size_refresh_if_stale(&ctx), Some(0));
    assert_eq!(fx.bak_sh_calls(), vec!["remote-size-refresh|1"]);
    // fresh within the TTL (default 3600 s): not called
    std::fs::write(fx.state.join("remote-size"), format!("{} 5 3 list\n", crate::ctx::now() - 60)).unwrap();
    assert_eq!(remote_size_refresh_if_stale(&ctx), None);
    assert_eq!(fx.bak_sh_calls().len(), 1);
    // older than a short TTL: called, and its rc comes back
    drop(ctx);
    fx.set("BAK_REMOTE_SIZE_TTL", "30");
    fx.file("bak-sh-rc", "1");
    let ctx = fx.ready_ctx();
    assert_eq!(remote_size_refresh_if_stale(&ctx), Some(1));
    fx.file("bak-sh-rc", "2");
    assert_eq!(remote_size_refresh_if_stale(&ctx), Some(2));
    assert_eq!(fx.bak_sh_calls().len(), 3);
    // an unparsable cache counts as stale
    std::fs::write(fx.state.join("remote-size"), "garbage\n").unwrap();
    assert!(remote_size_stale(&ctx));
}

#[test]
fn remote_size_refresh_rc_handling_mirrors_bash() {
    assert!(!size_refresh_warns(0));
    assert!(size_refresh_warns(1), "measuring failed: warn here");
    assert!(!size_refresh_warns(2), "no tools: bash already warned");
    assert!(size_refresh_warns(124) && size_refresh_warns(127), "timeout / cannot run");
}

#[test]
fn remote_size_refresh_without_bak_sh_is_skipped() {
    let fx = Fx::new();
    let ctx = fx.ready_ctx();
    assert_eq!(remote_size_refresh_if_stale(&ctx), None);
}

#[test]
fn successful_push_refreshes_the_size_through_bash_and_never_notifies_itself() {
    let mut fx = Fx::new();
    fx.with_bak_sh();
    fx.tag_snaps("works", &[id('a')], &id('a'));
    fx.file("snaps-all.json", &snaps_json(&[id('a')]));
    // an over-budget cache that is stale: bash's remote_size_refresh owns the over-budget alert
    std::fs::write(fx.state.join("remote-size"), "1 99999999999 1 list\n").unwrap();
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 0);
    assert_eq!(fx.bak_sh_calls(), vec!["remote-size-refresh|1"]);
    assert!(fx.notes.borrow().is_empty());
    // a failed push does not refresh
    drop(ctx);
    fx.file("copy-fails", "9");
    fx.set("BAK_PUSH_RETRIES", "1");
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 1);
    assert_eq!(fx.bak_sh_calls().len(), 1);
}

#[test]
fn unreadable_pushed_ids_fails_the_tag_and_is_left_alone() {
    // SAFETY: geteuid has no failure mode.
    if unsafe { libc::geteuid() } == 0 {
        return; // root reads anything
    }
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new();
    fx.tag_snaps("works", &[id('b')], &id('b'));
    let p = fx.state.join("pushed.ids");
    std::fs::write(&p, format!("{}\n", id('a'))).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
    let ctx = fx.ready_ctx();
    assert!(ctx.read_pushed().is_err());
    assert!(ctx.unpushed_ids().is_err());
    assert_eq!(push_tag(&ctx, "works", None), FAILED, "copied, but pushed.ids cannot be merged");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(fx.pushed(), format!("{}\n", id('a')), "never rewritten from nothing");
    // missing is simply empty
    std::fs::remove_file(&p).unwrap();
    assert_eq!(ctx.read_pushed().unwrap(), "");
}

#[test]
fn pending_is_unknown_when_listing_or_pushed_ids_fail() {
    let fx = Fx::new();
    fx.file(
        "snaps-all.json",
        &format!(r#"[{{"id":"{}","summary":{{"data_added_packed":40}}}},{{"id":"{}","summary":{{"data_added":2}}}}]"#, id('a'), id('b')),
    );
    std::fs::write(fx.state.join("pushed.ids"), format!("{}\n", id('b'))).unwrap();
    let mut ctx = fx.ctx();
    assert_eq!(crate::pending::pending_bytes(&mut ctx).unwrap(), Some(40));
    fx.file("fail-snapshots", "");
    assert_eq!(crate::pending::pending_bytes(&mut ctx).unwrap(), None);
    std::fs::remove_file(fx.d.join("fail-snapshots")).unwrap();
    // SAFETY: geteuid has no failure mode.
    if unsafe { libc::geteuid() } != 0 {
        use std::os::unix::fs::PermissionsExt;
        let p = fx.state.join("pushed.ids");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(crate::pending::pending_bytes(&mut ctx).unwrap(), None);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

// ---------- damaged local data and the verify gate ----------

/// restic's own lines from the two incidents (2026-12-08 ciphertext, 2026-11-17 plaintext hash).
const CIPHERTEXT: &str = "Fatal: decrypting blob <data/e773884a> from pack 53f5fe71: ciphertext verification failed";
const PLAINTEXT: &str = "Detected data corruption while saving blob 833926e7: hash mismatch";

#[test]
fn corruption_is_classified_from_restic_stderr() {
    assert!(is_corruption(CIPHERTEXT));
    assert!(is_corruption(PLAINTEXT));
    assert!(is_corruption("Load(<data/53f5fe71>, 0, 0) failed: hash mismatch"));
    assert!(is_corruption("read blob 833926e7 from 7f3a: wrong data returned, hash is 1b2c"));
    assert!(is_corruption("copy: decrypting blob <data/aa> from pack bb: ciphertext too short"));
    assert!(is_corruption(&format!("copying snapshot 1234 of [abcd]\n{CIPHERTEXT}\n")));
    for transient in [
        "copy failed",
        "Fatal: unable to open repository at s3:https://x/b: Get \"https://x\": dial tcp: i/o timeout",
        "unable to create lock in backend: repository is already locked by PID 1",
        "Fatal: wrong password or no key found",
        "",
    ] {
        assert!(!is_corruption(transient), "{transient}");
    }
    let err = format!("copying snapshot 1234\n{CIPHERTEXT}\nsome trailing line\n");
    assert_eq!(corruption_line(err.as_bytes()), CIPHERTEXT);
    assert_eq!(corruption_line(b"a\nb\n"), "b");
}

#[test]
fn damaged_data_is_corrupt_at_once_without_retries() {
    let fx = Fx::new();
    fx.tag_snaps("works", &[id('a')], &id('a'));
    fx.file("copy-fails", "9");
    fx.file("copy-err", &format!("{CIPHERTEXT}\n"));
    let ctx = fx.ready_ctx();
    fx.online.set(false); // not even asked: damage is not a network problem
    assert_eq!(push_tag(&ctx, "works", None), CORRUPT);
    assert_eq!(fx.copies().len(), 1);
    assert!(fx.sleeps.borrow().is_empty());
    assert_eq!(fx.pushed(), "");
}

impl Fx {
    /// `<local>/snapshots/<id>` written `age` seconds ago.
    fn snap_file(&self, id: &str, age: u64) {
        let dir = self.root().join("local/snapshots");
        std::fs::create_dir_all(&dir).unwrap();
        let f = std::fs::File::create(dir.join(id)).unwrap();
        f.set_modified(std::time::SystemTime::now() - Duration::from_secs(age)).unwrap();
    }
}

#[test]
fn gate_clears_only_snapshots_written_before_the_verify_or_already_pushed() {
    let fx = Fx::new();
    let (a, b, c, d) = (id('a'), id('b'), id('c'), id('d'));
    fx.snap_file(&a, 600);
    fx.snap_file(&b, 10);
    fx.snap_file(&c, 600);
    let ctx = fx.ready_ctx();
    let cut = std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap() - Duration::from_secs(60);
    let g = Gate { cutoff: Some(cut), hold: Hold::Wait, pushed: [c.clone()].into() };
    assert!(g.cleared(&ctx, &a));
    assert!(!g.cleared(&ctx, &b), "written after the verify started");
    assert!(g.cleared(&ctx, &c), "already in R2");
    assert!(!g.cleared(&ctx, &d), "no snapshot file: never assumed verified");
    let never = Gate { cutoff: None, hold: Hold::Wait, pushed: HashSet::new() };
    assert!(!never.cleared(&ctx, &a));
    // what a held tag gets
    assert_eq!(g.check(&ctx, "works", &a), None);
    assert_eq!(g.check(&ctx, "works", &b), Some(WAITING));
    assert_eq!(Gate { hold: Hold::Unverified, ..g }.check(&ctx, "works", &b), Some(FAILED));
    assert_eq!(Gate { cutoff: None, hold: Hold::Damaged, pushed: HashSet::new() }.check(&ctx, "works", &b), Some(CORRUPT));
}

#[test]
fn gate_holds_the_tag_without_copying_and_without_failing() {
    let mut fx = Fx::new();
    fx.set("BAK_VERIFY", "1");
    let (a, b) = (id('a'), id('b'));
    fx.tag_snaps("works", std::slice::from_ref(&a), &a);
    fx.tag_snaps("tabs", std::slice::from_ref(&b), &b);
    fx.file("snaps-all.json", &snaps_json(&[a.clone(), b.clone()]));
    fx.snap_file(&a, 3600);
    fx.snap_file(&b, 5);
    // verified 10 min ago (after a, before b): not due again yet, so b waits and nothing runs `check`
    std::fs::write(fx.state.join("last-verify.ts"), format!("{}\n", crate::ctx::now() - 600)).unwrap();
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 0);
    assert!(!fx.calls().iter().any(|l| l.contains("|check")));
    let copies = fx.copies();
    assert_eq!(copies.len(), 1);
    assert!(copies[0].ends_with(&a));
    assert_eq!(fx.pushed(), format!("{a}\n"));
    assert!(fx.notes.borrow().is_empty());
}

#[test]
fn heal_disabled_reports_damage_once_per_6h_and_other_tags_still_push() {
    let mut fx = Fx::new();
    fx.set("BAK_HEAL", "0");
    fx.tag_snaps("works", &[id('a')], &id('a'));
    fx.tag_snaps("tabs", &[id('b')], &id('b'));
    fx.file("copy-fails", "1");
    fx.file("copy-err", &format!("{CIPHERTEXT}\n"));
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 1);
    // tabs (before works in ALL_TAGS) hit the damage once; works still went
    assert_eq!(fx.copies().len(), 2);
    assert_eq!(fx.pushed(), format!("{}\n", id('a')));
    let notes = fx.notes.borrow().clone();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].starts_with("bak: tabs backup data is damaged | Not copied to R2"), "{notes:?}");
    assert!(notes[0].contains("bak heal"));
    assert!(fx.state.join("corrupt-alert.ts").exists());
    assert!(!fx.state.join("last-push.ts").exists());
    assert!(fx.sleeps.borrow().is_empty());
    // the next run within 6 h: same damage, no second notification
    drop(ctx);
    std::fs::remove_file(fx.d.join("copy-n")).unwrap();
    let mut ctx = fx.ctx();
    assert_eq!(cmd_push(&mut ctx).unwrap(), 1);
    assert_eq!(fx.notes.borrow().len(), 1);
}
