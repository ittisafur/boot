//! Shared state of one `bak` invocation: config, the restic runner once `setup_password` ran, the remote, and the
//! host hooks (VM check, network probe, notifications, sleep) that tests replace.
use anyhow::{bail, Context, Result};
use boot_core::config::Config;
use boot_core::proc::{which, Io, Run};
use boot_core::restic::{Call, Restic};
use std::collections::HashSet;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// `say`: stdout.
pub fn say(msg: &str) {
    println!("{msg}");
}

/// `warn`: `warn: ...` on stderr.
pub fn warn(msg: &str) {
    eprintln!("warn: {msg}");
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// (remote repository URL, connect timeout) -> reachable
pub type OnlineFn = Box<dyn Fn(&str, Duration) -> bool>;
/// (summary, body) of a critical desktop notification
pub type NotifyFn = Box<dyn Fn(&str, &str)>;

/// Replaceable host interactions.
pub struct Hooks {
    pub in_vm: Box<dyn Fn() -> bool>,
    pub online: OnlineFn,
    pub notify: NotifyFn,
    pub sleep: Box<dyn Fn(Duration)>,
}

impl Hooks {
    pub fn real() -> Self {
        Self {
            in_vm: Box::new(boot_core::sys::in_vm),
            online: Box::new(remote_online),
            notify: Box::new(boot_core::sys::notify_critical),
            sleep: Box::new(std::thread::sleep),
        }
    }
}

pub struct Ctx {
    pub cfg: Config,
    pub hooks: Hooks,
    restic: Option<Restic>,
    pub remote: Option<String>,
    /// Locks held until this context is dropped (main keeps it to the end, like bash's `exec 8>`).
    pub locks: Vec<boot_core::lock::Lock>,
}

impl Ctx {
    pub fn new(cfg: Config, hooks: Hooks) -> Self {
        Self { cfg, hooks, restic: None, remote: None, locks: Vec::new() }
    }

    /// Descriptors of the held locks, for children that must keep them held (the `restic copy`).
    pub fn held_fds(&self) -> Vec<std::os::fd::RawFd> {
        self.locks.iter().map(|l| l.raw_fd()).collect()
    }

    pub fn in_vm(&self) -> bool {
        (self.hooks.in_vm)()
    }

    pub fn state(&self, name: &str) -> PathBuf {
        self.cfg.state(name)
    }

    /// `stamp name`: the state file's content without trailing newlines, "" when missing.
    pub fn stamp(&self, name: &str) -> String {
        std::fs::read(self.state(name)).map(|b| String::from_utf8_lossy(&b).trim_end_matches('\n').to_string()).unwrap_or_default()
    }

    /// `now >"$STATE_DIR/name"`
    pub fn write_now(&self, name: &str) -> Result<()> {
        let p = self.state(name);
        std::fs::write(&p, format!("{}\n", now())).with_context(|| format!("cannot write {}", p.display()))
    }

    pub fn local(&self) -> String {
        self.cfg.local_repo.to_string_lossy().into_owned()
    }

    /// The restic runner; only after `setup_password`.
    pub fn restic(&self) -> &Restic {
        self.restic.as_ref().expect("setup_password runs before any restic call")
    }

    pub fn has_restic(&self) -> bool {
        self.restic.is_some()
    }

    /// restic from BAK_RESTIC, else PATH.
    pub fn restic_bin(&self) -> Option<PathBuf> {
        match &self.cfg.restic_bin {
            Some(p) => boot_core::proc::is_executable(p).then(|| p.clone()),
            None => which("restic"),
        }
    }

    /// `setup_password`: refuse state inside a git work tree, find restic, choose the password source (the
    /// environment's, else `<tokens>/.restic_password`; the same one for the FROM_ side of `restic copy`), create the
    /// state dir with mode 700.
    pub fn setup_password(&mut self) -> Result<()> {
        guard_state_paths(&self.cfg)?;
        if self.cfg.restic_bin_refused {
            bail!("BAK_RESTIC must be an absolute path");
        }
        let Some(bin) = self.restic_bin() else { bail!("restic not installed") };
        let mut r = Restic::new(bin);
        let env = &self.cfg.env;
        let pw = env.get("RESTIC_PASSWORD").map(str::to_string);
        let mut pwf = env.get("RESTIC_PASSWORD_FILE").map(str::to_string);
        if pw.is_none() && pwf.is_none() {
            let f = self.cfg.tokens_dir.join(".restic_password");
            if std::fs::File::open(&f).is_err() {
                bail!("missing {} (token-set restic_password)", f.display());
            }
            let f = f.to_string_lossy().into_owned();
            r.set_env("RESTIC_PASSWORD_FILE", &f);
            pwf = Some(f);
        }
        if let Some(f) = &pwf {
            r.set_env("RESTIC_FROM_PASSWORD_FILE", f);
        }
        if let Some(p) = &pw {
            r.set_env("RESTIC_FROM_PASSWORD", p);
        }
        let sd = &self.cfg.state_dir;
        std::fs::create_dir_all(sd).with_context(|| format!("cannot create {}", sd.display()))?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sd, std::fs::Permissions::from_mode(0o700)).with_context(|| format!("chmod {}", sd.display()))?;
        if let Some(old) = self.restic.take() {
            // keep S3 keys a previous remote_cfg added
            for k in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION"] {
                if let Some(v) = old.env_value(k) {
                    r.set_env(k, v);
                }
            }
        }
        self.restic = Some(r);
        Ok(())
    }

    /// `remote_cfg`: BAK_REPOSITORY, else token restic_repository; S3 keys from the r2 tokens unless the
    /// environment has them. false when no remote is configured.
    pub fn remote_cfg(&mut self) -> bool {
        let repo = self.cfg.env.get("BAK_REPOSITORY").map(str::to_string).unwrap_or_else(|| self.cfg.tok("restic_repository"));
        if repo.is_empty() {
            return false;
        }
        if repo.starts_with("s3:") {
            let env = &self.cfg.env;
            let mut set: Vec<(&str, String)> = Vec::new();
            if env.get("AWS_ACCESS_KEY_ID").is_none() {
                let k = self.cfg.tok("r2_access_key_id");
                if !k.is_empty() {
                    set.push(("AWS_ACCESS_KEY_ID", k));
                }
            }
            if env.get("AWS_SECRET_ACCESS_KEY").is_none() {
                let s = self.cfg.tok("r2_secret_access_key");
                if !s.is_empty() {
                    set.push(("AWS_SECRET_ACCESS_KEY", s));
                }
            }
            set.push(("AWS_DEFAULT_REGION", env.get_or("AWS_DEFAULT_REGION", "auto").to_string()));
            if let Some(r) = self.restic.as_mut() {
                for (k, v) in &set {
                    r.set_env(k, v);
                }
            }
        }
        self.remote = Some(repo);
        true
    }

    pub fn remote_online(&self) -> bool {
        match &self.remote {
            Some(r) => (self.hooks.online)(r, self.cfg.connect_timeout),
            None => false,
        }
    }

    /// `ensure_local`: create the local repo on first use (never the network), then drop stale locks.
    pub fn ensure_local(&self) -> Result<()> {
        let local = self.local();
        let r = self.restic();
        if !r.run(Call::new(&local, ["cat", "config"]).io(Io::Null, Io::Null)).ok() {
            std::fs::create_dir_all(&self.cfg.local_repo).with_context(|| format!("cannot create {local}"))?;
            let o = r.run(Call::new(&local, ["init"]).merged());
            if !o.ok() {
                eprintln!("{}", tail_lines(&o.stdout, 3));
                bail!("cannot open or create local repository {local}");
            }
            say(&format!("created local repository {local}"));
        }
        r.run(Call::new(&local, ["unlock"]).io(Io::Null, Io::Null));
        Ok(())
    }

    /// `local_ids [tag] [extra...]`: full ids in the local repo, oldest first. A failed listing warns and is Err.
    pub fn local_ids(&self, tag: Option<&str>, extra: &[&str]) -> Result<Vec<String>> {
        match self.restic().snapshots(&self.local(), tag, extra, None) {
            Ok(s) => Ok(boot_core::restic::ids(&s)),
            Err(e) => {
                let what = tag.map(|t| format!(" for {t}")).unwrap_or_default();
                warn(&format!("local snapshot listing{what} failed ({e})"));
                Err(e)
            }
        }
    }

    /// pushed.ids: "" when missing; any other read error is an error (never treated as "nothing pushed").
    pub fn read_pushed(&self) -> std::io::Result<String> {
        match std::fs::read(self.state("pushed.ids")) {
            Ok(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) => Err(e),
        }
    }

    /// `unpushed_ids`: local ids not listed (as an exact line) in pushed.ids.
    pub fn unpushed_ids(&self) -> Result<Vec<String>> {
        touch(&self.state("pushed.ids"));
        let ids = self.local_ids(None, &[])?;
        let pushed = self.read_pushed().context("cannot read pushed.ids")?;
        let pushed: HashSet<&str> = pushed.lines().collect();
        Ok(ids.into_iter().filter(|i| !pushed.contains(i.as_str())).collect())
    }
}

/// `touch`: create when missing, else bump the mtime. Best effort.
pub fn touch(p: &Path) {
    if let Ok(f) = std::fs::OpenOptions::new().append(true).create(true).open(p) {
        let _ = f.set_modified(SystemTime::now());
    }
}

/// `printf '%s\n' "$out" | tail -n N` of captured output (trailing newlines already stripped by `$(...)`).
pub fn tail_lines(out: &[u8], n: usize) -> String {
    let s = String::from_utf8_lossy(out);
    let s = s.trim_end_matches('\n');
    let lines: Vec<&str> = s.split('\n').collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

// ---------- state paths must never live in a git work tree ----------

fn git_out(dir: &Path, args: &[&str]) -> Option<String> {
    let o = Run::new("git")
        .args(["-c", "safe.directory=*", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-C"])
        .args([dir])
        .args(args)
        .io(Io::Capture, Io::Null)
        .run()
        .ok()?;
    o.ok().then(|| String::from_utf8_lossy(&o.stdout).trim_end_matches('\n').to_string())
}

fn dirname(p: &Path) -> PathBuf {
    match p.parent() {
        Some(q) if q.as_os_str().is_empty() => PathBuf::from("."),
        Some(q) => q.to_path_buf(),
        None => p.to_path_buf(),
    }
}

/// `git_tree_of`: the work-tree root when `p` (or its nearest existing ancestor) is inside one, also inside a .git dir.
pub fn git_tree_of(p: &Path) -> Option<String> {
    which("git")?;
    let mut p = p.to_path_buf();
    while !p.exists() && p != Path::new("/") && p != Path::new(".") {
        p = dirname(&p);
    }
    let mut p = std::fs::canonicalize(&p).unwrap_or(p);
    if !p.is_dir() {
        p = dirname(&p);
    }
    let inside = git_out(&p, &["rev-parse", "--is-inside-work-tree"]).as_deref() == Some("true")
        || git_out(&p, &["rev-parse", "--is-inside-git-dir"]).as_deref() == Some("true");
    if !inside {
        return None;
    }
    let top = git_out(&p, &["rev-parse", "--show-toplevel"]).or_else(|| {
        git_out(&p, &["rev-parse", "--absolute-git-dir"]).map(|g| dirname(Path::new(&g)).to_string_lossy().into_owned())
    });
    Some(top.unwrap_or_default())
}

pub fn guard_state_paths(cfg: &Config) -> Result<()> {
    for (label, p) in [
        ("STATE_DIR", &cfg.state_dir),
        ("STAGING", &cfg.staging),
        ("LOCAL_REPO", &cfg.local_repo),
        ("HINDSIGHT_STATE", &cfg.hs_state),
    ] {
        if let Some(top) = git_tree_of(p) {
            bail!(
                "{label} ({}) is inside the git work tree {top}. Backup state contains private data and must never live in a repository; set BAK_STATE_DIR / BAK_LOCAL_REPO to a path outside any repo.",
                p.display()
            );
        }
    }
    Ok(())
}

// ---------- reachability ----------

/// `remote_online`'s target: (host, port) for `s3:`/`rest:` URLs, None for anything else (assumed reachable).
/// Same string surgery as bash: the authority is cut at the first '/', userinfo dropped up to the last '@'.
pub fn probe_target(repo: &str) -> Option<(String, String)> {
    let u = repo.strip_prefix("s3:").or_else(|| repo.strip_prefix("rest:"))?;
    let (http, u) = match (u.strip_prefix("http://"), u.strip_prefix("https://")) {
        (Some(r), _) => (true, r),
        (_, Some(r)) => (false, r),
        _ => (false, u),
    };
    let hp = u.split('/').next().unwrap_or("");
    let hp = hp.rsplit('@').next().unwrap_or(hp);
    let host = hp.split(':').next().unwrap_or("");
    let port = if hp != host { hp.rsplit(':').next().unwrap_or("") } else if http { "80" } else { "443" };
    Some((host.to_string(), port.to_string()))
}

/// Cheap TCP probe of the remote (bash: `timeout 5 bash -c ": </dev/tcp/host/port"`), DNS included in the budget.
pub fn remote_online(repo: &str, timeout: Duration) -> bool {
    let Some((host, port)) = probe_target(repo) else { return true };
    tcp_probe(&host, &port, timeout)
}

pub fn tcp_probe(host: &str, port: &str, timeout: Duration) -> bool {
    let Ok(port) = port.parse::<u16>() else { return false };
    if host.is_empty() {
        return false;
    }
    let host = host.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    let deadline = Instant::now() + timeout;
    std::thread::spawn(move || {
        let ok = (host.as_str(), port).to_socket_addrs().ok().is_some_and(|mut addrs| {
            addrs.any(|a| {
                let left = deadline.saturating_duration_since(Instant::now());
                !left.is_zero() && TcpStream::connect_timeout(&a, left).is_ok()
            })
        });
        let _ = tx.send(ok);
    });
    rx.recv_timeout(timeout).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_targets_like_bash() {
        let t = |s: &str| probe_target(s).map(|(h, p)| format!("{h}:{p}"));
        assert_eq!(t("s3:https://acct.r2.cloudflarestorage.com/bucket/prefix").as_deref(), Some("acct.r2.cloudflarestorage.com:443"));
        assert_eq!(t("s3:http://minio.lan:9000/b").as_deref(), Some("minio.lan:9000"));
        assert_eq!(t("s3:http://minio.lan/b").as_deref(), Some("minio.lan:80"));
        assert_eq!(t("s3:s3.amazonaws.com/bucket").as_deref(), Some("s3.amazonaws.com:443"));
        assert_eq!(t("rest:https://host:8000/").as_deref(), Some("host:8000"));
        // userinfo is skipped: the probe goes to the host after the last '@'
        assert_eq!(t("rest:https://user:pw@host:8000/").as_deref(), Some("host:8000"));
        assert_eq!(t("rest:https://user:p@ss@host/x@y").as_deref(), Some("host:443"));
        assert_eq!(t("rest:http://user@host/").as_deref(), Some("host:80"));
        assert_eq!(t("/srv/restic"), None);
        assert_eq!(t("rclone:gdrive:backup"), None);
        assert_eq!(t("sftp:host:/x"), None);
    }

    #[test]
    fn tcp_probe_open_and_closed() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port().to_string();
        assert!(tcp_probe("127.0.0.1", &port, Duration::from_secs(2)));
        drop(l);
        assert!(!tcp_probe("127.0.0.1", "1", Duration::from_secs(2)));
        assert!(!tcp_probe("127.0.0.1", "notaport", Duration::from_secs(1)));
        assert!(!tcp_probe("", "443", Duration::from_secs(1)));
        assert!(remote_online("/local/path", Duration::from_secs(1)));
    }

    #[test]
    fn guard_refuses_state_in_a_repo() {
        if which("git").is_none() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        assert!(git_tree_of(&d.path().join("state/bak")).is_none());
        let ok = Run::new("git").args(["init", "-q"]).args([d.path()]).io(Io::Null, Io::Null).run().unwrap();
        assert!(ok.ok());
        let top = git_tree_of(&d.path().join("not/yet/created")).unwrap();
        assert_eq!(Path::new(&top), std::fs::canonicalize(d.path()).unwrap());
        assert!(git_tree_of(&d.path().join(".git/objects")).is_some());
    }

    #[test]
    fn tail_lines_like_tail() {
        assert_eq!(tail_lines(b"a\nb\nc\nd\n\n", 3), "b\nc\nd");
        assert_eq!(tail_lines(b"x", 3), "x");
    }
}
