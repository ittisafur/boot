//! `bak` configuration: the optional env file, typed `BAK_*` defaults, tokens and per-tag retention. Mirrors the bash
//! script's header block: every `${VAR:-default}` treats an empty value as unset, the env file holds only `BAK_*` keys,
//! is never executed and never overrides the environment.
use std::collections::{BTreeSet, HashMap};
use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;

static WARNED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// `warn: <msg>` on stderr, at most once per process for each distinct message. Returns whether it printed.
pub fn warn_once(msg: &str) -> bool {
    let mut w = WARNED.lock().unwrap_or_else(|e| e.into_inner());
    if !w.insert(msg.to_string()) {
        return false;
    }
    eprintln!("warn: {msg}");
    true
}

/// Every backup set, in push order: small and precious first, bulky and secondary last.
pub const ALL_TAGS: [&str; 9] =
    ["learnings", "tabs", "history", "browsers", "works", "media", "databases", "downloads", "home"];

/// The only host the status report (and its bearer) may go to.
pub const STATUS_ORIGIN: &str = "https://boot.ittisafur.com";

/// Parses an env file exactly like bash's `while IFS='=' read -r _k _v; case $_k in BAK_[A-Z0-9_]*)`:
/// the key is everything before the first `=`, the value the rest; one double quote is stripped from each end.
/// Keys must be `BAK_` + `[A-Z0-9_]` + name characters (bash would abort on any other name). Earlier lines win.
pub fn parse_env_file(content: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in content.split('\n') {
        if line.contains('\0') {
            continue; // never reaches set_var (which panics on NUL)
        }
        let (k, rest) = match line.split_once('=') {
            Some((k, r)) => (k, r),
            None => (line, ""),
        };
        if !valid_key(k) || out.iter().any(|(ok, _)| ok == k) {
            continue;
        }
        // `read` drops a single trailing delimiter when it ends the only remaining field ("a=" -> "a", "a=b=" kept).
        let mut v = rest;
        if v.ends_with('=') && v.matches('=').count() == 1 {
            v = &v[..v.len() - 1];
        }
        let v = v.strip_prefix('"').unwrap_or(v);
        let v = v.strip_suffix('"').unwrap_or(v);
        out.push((k.to_string(), v.to_string()));
    }
    out
}

fn valid_key(k: &str) -> bool {
    let Some(rest) = k.strip_prefix("BAK_") else { return false };
    let mut chars = rest.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A snapshot of the environment (the process env plus the env file); `get` follows `${VAR:-}`.
#[derive(Clone, Default)]
pub struct Env {
    vars: HashMap<String, String>,
}

impl Env {
    pub fn from_map(vars: HashMap<String, String>) -> Self {
        Self { vars }
    }

    /// The process environment (non-UTF-8 values are skipped).
    pub fn from_process() -> Self {
        Self { vars: std::env::vars_os().filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))).collect() }
    }

    /// Adds the env file's keys that the environment does not already define (even as empty: `${!k+x}`).
    /// Returns the pairs actually added, so the caller can export them to child processes.
    pub fn merge_env_file(&mut self, content: &str) -> Vec<(String, String)> {
        let mut added = Vec::new();
        for (k, v) in parse_env_file(content) {
            if !self.vars.contains_key(&k) {
                self.vars.insert(k.clone(), v.clone());
                added.push((k, v));
            }
        }
        added
    }

    /// `${k:-}`: None when unset or empty.
    pub fn get(&self, k: &str) -> Option<&str> {
        self.vars.get(k).map(String::as_str).filter(|v| !v.is_empty())
    }

    pub fn get_or<'a>(&'a self, k: &str, default: &'a str) -> &'a str {
        self.get(k).unwrap_or(default)
    }

    /// `[ "${k:-}" = 1 ]`
    pub fn is_one(&self, k: &str) -> bool {
        self.get(k) == Some("1")
    }
}

/// `${k:-default}` as a number; an unparsable value is reported (in `warnings`) and the default used.
fn num<T: FromStr + Display + Copy>(env: &Env, warnings: &mut Vec<String>, k: &str, default: T) -> T {
    let Some(v) = env.get(k) else { return default };
    v.trim().parse().unwrap_or_else(|_| {
        warnings.push(format!("invalid {k}={v}, using default {default}"));
        default
    })
}

/// `${k:-default}` as a `timeout`/`sleep` duration (default in seconds); unparsable values as in `num`.
fn dur(env: &Env, warnings: &mut Vec<String>, k: &str, default: u64) -> Duration {
    let Some(v) = env.get(k) else { return Duration::from_secs(default) };
    parse_duration(v).unwrap_or_else(|| {
        warnings.push(format!("invalid {k}={v}, using default {default}"));
        Duration::from_secs(default)
    })
}

/// Like `dur` for a child's timeout: 0 means no timeout at all (coreutils `timeout 0`).
fn timeout(env: &Env, warnings: &mut Vec<String>, k: &str, default: u64) -> Option<Duration> {
    Some(dur(env, warnings, k, default)).filter(|d| !d.is_zero())
}

/// An override path (`BAK_RESTIC`, `BAK_SH`) is only used when absolute: a relative one would depend on the cwd.
fn abs_path(env: &Env, warnings: &mut Vec<String>, k: &str) -> Option<PathBuf> {
    let p = PathBuf::from(env.get(k)?);
    if p.is_absolute() {
        return Some(p);
    }
    warnings.push(format!("{k} must be an absolute path, ignoring {}", p.display()));
    None
}

/// `BAK_KEEP_<TAG>` tokens: only `--keep-(last|hourly|daily|weekly|monthly|yearly) <integer>` and
/// `--keep-within[-hourly|-daily|-weekly|-monthly|-yearly] <duration like 2d or 1y5m7d2h>` pairs.
pub fn valid_keep(tokens: &[String]) -> bool {
    let int = |v: &str| {
        let d = v.strip_prefix('-').unwrap_or(v);
        !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
    };
    let within = |v: &str| {
        let mut digits = 0;
        let mut parts = 0;
        for b in v.bytes() {
            match b {
                b'0'..=b'9' => digits += 1,
                b'y' | b'm' | b'd' | b'h' if digits > 0 => {
                    digits = 0;
                    parts += 1;
                }
                _ => return false,
            }
        }
        parts > 0 && digits == 0
    };
    !tokens.is_empty()
        && tokens.len().is_multiple_of(2)
        && tokens.chunks(2).all(|p| {
            let (flag, v) = (p[0].as_str(), p[1].as_str());
            match flag.strip_prefix("--keep-") {
                Some("last" | "hourly" | "daily" | "weekly" | "monthly" | "yearly") => int(v),
                Some("within" | "within-hourly" | "within-daily" | "within-weekly" | "within-monthly" | "within-yearly") => {
                    within(v)
                }
                _ => false,
            }
        })
}

/// `BAK_ENV_FILE`, default `~/.config/backup/bak.env`.
pub fn env_file_path(env: &Env, home: &Path) -> PathBuf {
    env.get("BAK_ENV_FILE").map(PathBuf::from).unwrap_or_else(|| home.join(".config/backup/bak.env"))
}

/// Parses a coreutils `timeout`/`sleep` duration: a number with an optional s/m/h/d suffix.
pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    let (num, mult) = match s.chars().last()? {
        's' => (&s[..s.len() - 1], 1.0),
        'm' => (&s[..s.len() - 1], 60.0),
        'h' => (&s[..s.len() - 1], 3600.0),
        'd' => (&s[..s.len() - 1], 86400.0),
        _ => (s, 1.0),
    };
    let v: f64 = num.parse().ok()?;
    (v.is_finite() && v >= 0.0).then(|| Duration::from_secs_f64(v * mult))
}

/// Typed `BAK_*` settings used by push / report / pending-bytes / shutdown-push (defaults from the bash header).
pub struct Config {
    pub env: Env,
    pub home: PathBuf,
    pub tokens_dir: PathBuf,
    pub state_dir: PathBuf,
    pub local_repo: PathBuf,
    pub staging: PathBuf,
    pub hs_state: PathBuf,
    /// `BAK_HOST`, else the kernel hostname (unsanitised, like `$(hostname)`).
    pub host: String,
    /// KiB/s strings passed to restic as-is; "0" disables.
    pub limit_up: String,
    pub limit_down: String,
    pub push_retries: u64,
    pub push_backoff: u64,
    pub push_alert_hours: i64,
    /// None = no timeout (`BAK_PUSH_TIMEOUT=0`), as for the other child timeouts below.
    pub push_timeout: Option<Duration>,
    pub connect_timeout: Duration,
    pub push_defer_bytes: u64,
    pub shutdown_push: Option<Duration>,
    pub remote_size_ttl: i64,
    pub remote_budget: u64,
    pub tag_size_ttl: i64,
    pub git_scan_ttl: i64,
    pub browse: bool,
    pub browse_timeout: Option<Duration>,
    pub history_browse: bool,
    pub history_browse_timeout: Option<Duration>,
    pub status_url: String,
    pub status_in_vm: bool,
    /// `BACKUP_PUSH_IN_VM=1` (not a BAK_ key: it never comes from the env file).
    pub push_in_vm: bool,
    pub allow_reupload: bool,
    /// `BAK_VERIFY` (default 1; "0" disables): `bak push` runs a local `check --read-data` before copying anything
    /// newer than the last clean verify.
    pub verify: bool,
    /// `BAK_VERIFY_MIN_INTERVAL` seconds between two verifies run by push (default 3600).
    pub verify_min_interval: i64,
    /// `BAK_HEAL` (default 1; "0" = notify only): push heals damaged local data it found.
    pub heal: bool,
    /// `BAK_HEAL_REMOTE` (default 1): heal may copy snapshots back from the remote for data the sources lost.
    pub heal_remote: bool,
    /// `BAK_HEAL_LOCK_WAIT` seconds heal waits for the tag and remote locks (default 3600, like `flock -w`).
    pub heal_lock_wait: u64,
    /// `BAK_RESTIC`: restic binary override (tests; absolute paths only); else `restic` from PATH.
    pub restic_bin: Option<PathBuf>,
    /// BAK_RESTIC was set but relative: restic must not silently come from PATH instead.
    pub restic_bin_refused: bool,
    /// `BAK_SH`: the bash implementation, for commands not ported yet (absolute paths only).
    pub bak_sh: Option<PathBuf>,
    /// Settings that were invalid and replaced by their default (already printed once by `new`).
    pub warnings: Vec<String>,
}

impl Config {
    pub fn new(env: Env, hostname: impl FnOnce() -> String) -> Self {
        let home = env.get("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
        let tokens_dir = env.get("BAK_TOKENS_DIR").map(PathBuf::from).unwrap_or_else(|| home.join(".tokens"));
        let state_dir = env.get("BAK_STATE_DIR").map(PathBuf::from).unwrap_or_else(|| {
            env.get("XDG_STATE_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".local/state")).join("bak")
        });
        let local_repo = env.get("BAK_LOCAL_REPO").map(PathBuf::from).unwrap_or_else(|| state_dir.join("local"));
        let w = &mut Vec::new();
        let cfg = Self {
            tokens_dir,
            staging: state_dir.join("staging"),
            hs_state: state_dir.join("hindsight"),
            local_repo,
            host: env.get("BAK_HOST").map(str::to_string).unwrap_or_else(hostname),
            limit_up: env.get_or("BAK_LIMIT_UPLOAD", "2048").to_string(),
            limit_down: env.get_or("BAK_LIMIT_DOWNLOAD", "0").to_string(),
            push_retries: num(&env, w, "BAK_PUSH_RETRIES", 3),
            push_backoff: num(&env, w, "BAK_PUSH_BACKOFF", 30),
            push_alert_hours: num(&env, w, "BAK_PUSH_ALERT_HOURS", 24),
            push_timeout: timeout(&env, w, "BAK_PUSH_TIMEOUT", 21600),
            connect_timeout: dur(&env, w, "BAK_CONNECT_TIMEOUT", 5),
            push_defer_bytes: num(&env, w, "BAK_PUSH_DEFER_BYTES", 838_860_800),
            shutdown_push: timeout(&env, w, "BAK_SHUTDOWN_PUSH_SEC", 90),
            remote_size_ttl: num(&env, w, "BAK_REMOTE_SIZE_TTL", 3600),
            remote_budget: num(&env, w, "BAK_REMOTE_BUDGET", 6_442_450_944),
            tag_size_ttl: num(&env, w, "BAK_TAG_SIZE_TTL", 86400),
            git_scan_ttl: num(&env, w, "BAK_GIT_SCAN_TTL", 21600),
            browse: env.get_or("BAK_BROWSE", "1") != "0",
            browse_timeout: timeout(&env, w, "BAK_BROWSE_TIMEOUT", 60),
            history_browse: env.get_or("BAK_HISTORY_BROWSE", "1") != "0",
            history_browse_timeout: timeout(&env, w, "BAK_HISTORY_BROWSE_TIMEOUT", 90),
            status_url: env.get("BAK_STATUS_URL").map(str::to_string).unwrap_or_else(|| format!("{STATUS_ORIGIN}/sync/status")),
            status_in_vm: env.is_one("BAK_STATUS_IN_VM"),
            push_in_vm: env.is_one("BACKUP_PUSH_IN_VM"),
            allow_reupload: env.is_one("BAK_PUSH_ALLOW_REUPLOAD"),
            verify: env.get_or("BAK_VERIFY", "1") != "0",
            verify_min_interval: num(&env, w, "BAK_VERIFY_MIN_INTERVAL", 3600),
            heal: env.get_or("BAK_HEAL", "1") != "0",
            heal_remote: env.get_or("BAK_HEAL_REMOTE", "1") != "0",
            heal_lock_wait: num(&env, w, "BAK_HEAL_LOCK_WAIT", 3600),
            restic_bin: abs_path(&env, w, "BAK_RESTIC"),
            bak_sh: abs_path(&env, w, "BAK_SH"),
            restic_bin_refused: env.get("BAK_RESTIC").is_some_and(|p| !Path::new(p).is_absolute()),
            state_dir,
            home,
            env,
            warnings: Vec::new(),
        };
        let warnings = std::mem::take(w);
        for m in &warnings {
            warn_once(m);
        }
        Self { warnings, ..cfg }
    }

    /// `tok name`: the first readable of `<tokens>/.<name>`, `<tokens>/<name>`, with every newline removed; "" if none.
    pub fn tok(&self, name: &str) -> String {
        tok(&self.tokens_dir, name)
    }

    /// restic `--keep-*` args for a tag; `BAK_KEEP_<TAG>` overrides (split on whitespace like `$(keep_for t)`) when
    /// it passes `valid_keep`, else one warning and the default.
    pub fn keep_for(&self, tag: &str) -> Vec<String> {
        let split = |v: &str| v.split_whitespace().map(str::to_string).collect::<Vec<_>>();
        let k = format!("BAK_KEEP_{}", tag.to_ascii_uppercase());
        let default = default_keep(tag);
        match self.env.get(&k) {
            Some(v) if valid_keep(&split(v)) => split(v),
            Some(v) => {
                warn_once(&format!("invalid {k}={v}, using default {default}"));
                split(default)
            }
            None => split(default),
        }
    }

    /// `lim_args`: rate-limit flags for remote operations.
    pub fn lim_args(&self) -> Vec<String> {
        let mut a = Vec::new();
        if self.limit_up != "0" {
            a.extend(["--limit-upload".to_string(), self.limit_up.clone()]);
        }
        if self.limit_down != "0" {
            a.extend(["--limit-download".to_string(), self.limit_down.clone()]);
        }
        a
    }

    pub fn state(&self, name: &str) -> PathBuf {
        self.state_dir.join(name)
    }
}

pub fn tok(tokens_dir: &Path, name: &str) -> String {
    for p in [tokens_dir.join(format!(".{name}")), tokens_dir.join(name)] {
        if let Ok(b) = std::fs::read(&p) {
            return String::from_utf8_lossy(&b).replace('\n', "");
        }
    }
    String::new()
}

fn default_keep(tag: &str) -> &'static str {
    match tag {
        "tabs" => "--keep-hourly 24 --keep-daily 7",
        "browsers" => "--keep-daily 3 --keep-weekly 2",
        "learnings" => "--keep-hourly 24 --keep-daily 14 --keep-weekly 8 --keep-monthly 12",
        "works" | "history" => "--keep-daily 14 --keep-weekly 8 --keep-monthly 12",
        "media" => "--keep-daily 7 --keep-weekly 4 --keep-monthly 6",
        "databases" => "--keep-daily 3 --keep-weekly 2",
        "downloads" | "home" => "--keep-weekly 4 --keep-monthly 3",
        _ => "--keep-daily 14 --keep-weekly 8 --keep-monthly 12",
    }
}

/// Kernel hostname, like `hostname(1)`.
pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Env {
        Env::from_map(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect())
    }

    #[test]
    fn env_file_matches_bash_read() {
        let f = "BAK_A=1\nBAK_B=\"quoted value\"\n# BAK_C=comment\n  BAK_D=indented\nexport BAK_E=x\nOTHER=1\nbak_f=lower\n\
                 BAK_G=a=b\nBAK_H=a=\nBAK_I='single'\nBAK_A=second\nBAK_J=\"half\nBAK_=nope\nBAK_K\nBAK_L=crlf\r\nBAK_9=d";
        let got = parse_env_file(f);
        let want: Vec<(String, String)> = [
            ("BAK_A", "1"),
            ("BAK_B", "quoted value"),
            ("BAK_G", "a=b"),
            ("BAK_H", "a"),
            ("BAK_I", "'single'"),
            ("BAK_J", "half"),
            ("BAK_K", ""),
            ("BAK_L", "crlf\r"),
            ("BAK_9", "d"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn process_env_wins_even_when_empty() {
        let mut e = env(&[("BAK_A", "env"), ("BAK_B", "")]);
        let added = e.merge_env_file("BAK_A=file\nBAK_B=file\nBAK_C=file\n");
        assert_eq!(added, vec![("BAK_C".to_string(), "file".to_string())]);
        assert_eq!(e.get("BAK_A"), Some("env"));
        assert_eq!(e.get("BAK_B"), None); // set but empty: `${BAK_B:-default}` takes the default
        assert_eq!(e.get("BAK_C"), Some("file"));
    }

    #[test]
    fn typed_defaults_and_overrides() {
        let c = Config::new(env(&[("HOME", "/h")]), || "box".into());
        assert_eq!(c.state_dir, PathBuf::from("/h/.local/state/bak"));
        assert_eq!(c.local_repo, PathBuf::from("/h/.local/state/bak/local"));
        assert_eq!(c.tokens_dir, PathBuf::from("/h/.tokens"));
        assert_eq!(c.host, "box");
        assert_eq!((c.push_retries, c.push_backoff, c.push_alert_hours), (3, 30, 24));
        assert_eq!(c.push_timeout, Some(Duration::from_secs(21600)));
        assert_eq!(c.shutdown_push, Some(Duration::from_secs(90)));
        assert!(c.warnings.is_empty());
        assert_eq!(c.connect_timeout, Duration::from_secs(5));
        assert_eq!((c.push_defer_bytes, c.remote_budget), (838_860_800, 6_442_450_944));
        assert_eq!((c.remote_size_ttl, c.tag_size_ttl, c.git_scan_ttl), (3600, 86400, 21600));
        assert_eq!(c.lim_args(), vec!["--limit-upload", "2048"]);
        assert_eq!(c.status_url, "https://boot.ittisafur.com/sync/status");
        assert!(c.browse && !c.status_in_vm && !c.push_in_vm && !c.allow_reupload);

        let c = Config::new(
            env(&[
                ("HOME", "/h"),
                ("XDG_STATE_HOME", "/x"),
                ("BAK_LIMIT_UPLOAD", "0"),
                ("BAK_LIMIT_DOWNLOAD", "100"),
                ("BAK_PUSH_RETRIES", ""),
                ("BAK_PUSH_TIMEOUT", "2m"),
                ("BAK_BROWSE", "0"),
                ("BACKUP_PUSH_IN_VM", "1"),
                ("BAK_HOST", "named"),
            ]),
            || "box".into(),
        );
        assert_eq!(c.state_dir, PathBuf::from("/x/bak"));
        assert_eq!(c.lim_args(), vec!["--limit-download", "100"]);
        assert_eq!(c.push_retries, 3);
        assert_eq!(c.push_timeout, Some(Duration::from_secs(120)));
        assert!(!c.browse && c.push_in_vm);
        assert_eq!(c.host, "named");
    }

    #[test]
    fn verify_and_heal_settings() {
        let c = Config::new(env(&[("HOME", "/h")]), String::new);
        assert!(c.verify && c.heal && c.heal_remote);
        assert_eq!((c.verify_min_interval, c.heal_lock_wait), (3600, 3600));
        // empty is unset (`${VAR:-1}`); only "0" turns a switch off
        let c = Config::new(
            env(&[
                ("HOME", "/h"),
                ("BAK_VERIFY", "0"),
                ("BAK_HEAL", "0"),
                ("BAK_HEAL_REMOTE", ""),
                ("BAK_VERIFY_MIN_INTERVAL", "60"),
                ("BAK_HEAL_LOCK_WAIT", "5"),
            ]),
            String::new,
        );
        assert!(!c.verify && !c.heal && c.heal_remote);
        assert_eq!((c.verify_min_interval, c.heal_lock_wait), (60, 5));
        let c = Config::new(env(&[("HOME", "/h"), ("BAK_HEAL_REMOTE", "0"), ("BAK_VERIFY", "yes"), ("BAK_HEAL_LOCK_WAIT", "-1")]), String::new);
        assert!(!c.heal_remote && c.verify);
        assert_eq!(c.heal_lock_wait, 3600);
        assert_eq!(c.warnings, vec!["invalid BAK_HEAL_LOCK_WAIT=-1, using default 3600"]);
    }

    #[test]
    fn zero_timeout_means_none() {
        let c = Config::new(
            env(&[
                ("HOME", "/h"),
                ("BAK_PUSH_TIMEOUT", "0"),
                ("BAK_SHUTDOWN_PUSH_SEC", "0s"),
                ("BAK_BROWSE_TIMEOUT", "0"),
                ("BAK_HISTORY_BROWSE_TIMEOUT", "0m"),
            ]),
            String::new,
        );
        assert_eq!((c.push_timeout, c.shutdown_push, c.browse_timeout, c.history_browse_timeout), (None, None, None, None));
        assert!(c.warnings.is_empty());
    }

    #[test]
    fn invalid_numbers_warn_and_use_the_default() {
        let c = Config::new(
            env(&[
                ("HOME", "/h"),
                ("BAK_PUSH_RETRIES", "three"),
                ("BAK_REMOTE_BUDGET", "-5"),
                ("BAK_PUSH_TIMEOUT", "6 hours"),
                ("BAK_PUSH_BACKOFF", " 7 "),
            ]),
            String::new,
        );
        assert_eq!((c.push_retries, c.remote_budget, c.push_backoff), (3, 6_442_450_944, 7));
        assert_eq!(c.push_timeout, Some(Duration::from_secs(21600)));
        assert_eq!(
            c.warnings,
            vec![
                "invalid BAK_PUSH_RETRIES=three, using default 3",
                "invalid BAK_PUSH_TIMEOUT=6 hours, using default 21600",
                "invalid BAK_REMOTE_BUDGET=-5, using default 6442450944",
            ]
        );
        assert!(!warn_once("invalid BAK_PUSH_RETRIES=three, using default 3"), "printed once only");
    }

    #[test]
    fn override_paths_must_be_absolute() {
        let c = Config::new(env(&[("HOME", "/h"), ("BAK_SH", "bak-sh"), ("BAK_RESTIC", "./restic")]), String::new);
        assert_eq!((c.bak_sh.as_deref(), c.restic_bin.as_deref()), (None, None));
        assert!(c.restic_bin_refused);
        assert_eq!(c.warnings.len(), 2);
        let c = Config::new(env(&[("HOME", "/h"), ("BAK_SH", "/x/bak-sh"), ("BAK_RESTIC", "/x/restic")]), String::new);
        assert_eq!(c.bak_sh.as_deref(), Some(Path::new("/x/bak-sh")));
        assert_eq!(c.restic_bin.as_deref(), Some(Path::new("/x/restic")));
        assert!(!c.restic_bin_refused);
    }

    #[test]
    fn keep_overrides_are_allowlisted() {
        let v = |s: &str| valid_keep(&s.split_whitespace().map(String::from).collect::<Vec<_>>());
        assert!(v("--keep-last 2"));
        assert!(v("--keep-hourly 24 --keep-daily 7 --keep-yearly -1"));
        assert!(v("--keep-within 2d --keep-within-daily 1y5m7d2h"));
        assert!(!v(""));
        assert!(!v("--keep-last"));
        assert!(!v("--keep-last two"));
        assert!(!v("--keep-daily=7"));
        assert!(!v("--keep-tag x"));
        assert!(!v("--keep-within 2"));
        assert!(!v("--keep-within d2"));
        assert!(!v("--keep-within 2w"));
        assert!(!v("--keep-last 2 --prune"));
        assert!(!v("--keep-last 2 --password-command x"));
        let c = Config::new(env(&[("HOME", "/h"), ("BAK_KEEP_TABS", "--keep-last 2 --prune")]), String::new);
        assert_eq!(c.keep_for("tabs"), vec!["--keep-hourly", "24", "--keep-daily", "7"]);
    }

    #[test]
    fn nul_lines_are_skipped() {
        assert_eq!(parse_env_file("BAK_A=x\0y\nBAK_B=ok\n"), vec![("BAK_B".to_string(), "ok".to_string())]);
    }

    #[test]
    fn keep_for_table_and_override() {
        let c = Config::new(env(&[("HOME", "/h"), ("BAK_KEEP_BROWSERS", " --keep-last  2 ")]), String::new);
        assert_eq!(c.keep_for("tabs"), vec!["--keep-hourly", "24", "--keep-daily", "7"]);
        assert_eq!(c.keep_for("home"), vec!["--keep-weekly", "4", "--keep-monthly", "3"]);
        assert_eq!(c.keep_for("browsers"), vec!["--keep-last", "2"]);
        assert_eq!(c.keep_for("learnings").len(), 8);
        assert_eq!(c.keep_for("unknown"), vec!["--keep-daily", "14", "--keep-weekly", "8", "--keep-monthly", "12"]);
    }

    #[test]
    fn tok_prefers_dotfile_and_strips_newlines() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(tok(d.path(), "boot"), "");
        std::fs::write(d.path().join("boot"), "plain\n").unwrap();
        assert_eq!(tok(d.path(), "boot"), "plain");
        std::fs::write(d.path().join(".boot"), "a\nb\n").unwrap();
        assert_eq!(tok(d.path(), "boot"), "ab");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("5"), Some(Duration::from_secs(5)));
        assert_eq!(parse_duration("90s"), Some(Duration::from_secs(90)));
        assert_eq!(parse_duration("1.5"), Some(Duration::from_millis(1500)));
        assert_eq!(parse_duration("1d"), Some(Duration::from_secs(86400)));
        assert_eq!(parse_duration("x"), None);
        assert_eq!(parse_duration("-1"), None);
    }
}
