//! restic as a CLI: environment (repository, password file, S3 keys) set per call and never in argv, optional
//! per-call timeout, typed parsing of `snapshots --json`, `stats --json` and `cat config`. A failed or unparsable
//! listing is an error, never an empty list.
use crate::proc::{Io, Outcome, Run};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::PathBuf;
use std::time::Duration;

/// The restic binary plus the environment every call gets (password-file / FROM_ variants, AWS keys). Values may be
/// secrets: there is deliberately no Debug impl.
pub struct Restic {
    pub bin: PathBuf,
    env: Vec<(String, String)>,
}

/// One restic invocation.
pub struct Call<'a> {
    pub repo: &'a str,
    pub from_repo: Option<&'a str>,
    pub args: Vec<String>,
    pub timeout: Option<Duration>,
    pub stdout: Io,
    pub stderr: Io,
    pub merged: bool,
    /// Grace before SIGKILL after the timeout (None: TERM only, then wait).
    pub kill_after: Option<Duration>,
    /// Descriptors the restic child inherits (a held flock, like bash's `exec 8>`).
    pub inherit_fds: Vec<std::os::fd::RawFd>,
    /// Working directory (`repair packs` saves its backup copies of the damaged packs there).
    pub current_dir: Option<PathBuf>,
    /// `nice -n 19 ionice -c3` (long local reads such as `check --read-data`).
    pub low_priority: bool,
}

impl<'a> Call<'a> {
    pub fn new<S: AsRef<str>>(repo: &'a str, args: impl IntoIterator<Item = S>) -> Self {
        Self {
            repo,
            from_repo: None,
            args: args.into_iter().map(|s| s.as_ref().to_string()).collect(),
            timeout: None,
            stdout: Io::Inherit,
            stderr: Io::Inherit,
            merged: false,
            kill_after: Some(Duration::from_secs(10)),
            inherit_fds: Vec::new(),
            current_dir: None,
            low_priority: false,
        }
    }
    pub fn current_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.current_dir = Some(dir.into());
        self
    }
    pub fn low_priority(mut self) -> Self {
        self.low_priority = true;
        self
    }
    pub fn kill_after(mut self, k: Option<Duration>) -> Self {
        self.kill_after = k;
        self
    }
    pub fn inherit_fd(mut self, fd: std::os::fd::RawFd) -> Self {
        self.inherit_fds.push(fd);
        self
    }
    pub fn from(mut self, repo: &'a str) -> Self {
        self.from_repo = Some(repo);
        self
    }
    pub fn timeout(mut self, t: Option<Duration>) -> Self {
        self.timeout = t;
        self
    }
    pub fn io(mut self, stdout: Io, stderr: Io) -> Self {
        self.stdout = stdout;
        self.stderr = stderr;
        self
    }
    pub fn merged(mut self) -> Self {
        self.merged = true;
        self
    }
}

impl Restic {
    pub fn new(bin: PathBuf) -> Self {
        Self { bin, env: Vec::new() }
    }

    /// Sets (or replaces) an environment variable for every call.
    pub fn set_env(&mut self, k: &str, v: &str) {
        self.env.retain(|(ek, _)| ek != k);
        self.env.push((k.to_string(), v.to_string()));
    }

    pub fn env_value(&self, k: &str) -> Option<&str> {
        self.env.iter().find(|(ek, _)| ek == k).map(|(_, v)| v.as_str())
    }

    /// Runs one call. A restic that cannot be started counts as rc 127 (like the shell).
    pub fn run(&self, c: Call) -> Outcome {
        let mut r = Run::new(&self.bin).args(&c.args).timeout(c.timeout).kill_after(c.kill_after).io(c.stdout, c.stderr);
        for fd in c.inherit_fds {
            r = r.inherit_fd(fd);
        }
        if c.merged {
            r = r.merged();
        }
        if let Some(d) = &c.current_dir {
            r = r.current_dir(d);
        }
        if c.low_priority {
            r = r.low_priority();
        }
        for (k, v) in &self.env {
            r = r.env(k, v);
        }
        r = r.env("RESTIC_REPOSITORY", c.repo);
        if let Some(f) = c.from_repo {
            r = r.env("RESTIC_FROM_REPOSITORY", f);
        }
        r.run().unwrap_or_else(|e| Outcome { rc: 127, stderr: format!("cannot run restic: {e}").into_bytes(), ..Default::default() })
    }

    /// `restic --no-lock snapshots [--tag T] [extra...] --json`, parsed. Err carries the last stderr line.
    pub fn snapshots(&self, repo: &str, tag: Option<&str>, extra: &[&str], timeout: Option<Duration>) -> Result<Vec<Snapshot>> {
        let mut args = vec!["--no-lock".to_string(), "snapshots".to_string()];
        if let Some(t) = tag {
            args.extend(["--tag".to_string(), t.to_string()]);
        }
        args.extend(extra.iter().map(|s| s.to_string()));
        args.push("--json".to_string());
        let o = self.run(Call::new(repo, args).timeout(timeout).io(Io::Capture, Io::Capture));
        if !o.ok() {
            bail!("{}", crate::proc::last_line(&o.stderr, 120));
        }
        parse_snapshots(&o.stdout)
    }

    /// `chunker_polynomial` from `restic cat config` (stdout whatever the exit code, like the bash pipe); None if absent.
    pub fn chunker_polynomial(&self, repo: &str) -> Option<String> {
        let o = self.run(Call::new(repo, ["cat", "config"]).io(Io::Capture, Io::Null));
        parse_polynomial(&o.stdout)
    }
}

/// One entry of `restic snapshots --json`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Snapshot {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub time: String,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub summary: Option<Summary>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Default)]
pub struct Summary {
    #[serde(default)]
    pub data_added: Option<u64>,
    #[serde(default)]
    pub data_added_packed: Option<u64>,
}

impl Snapshot {
    pub fn has_tag(&self, t: &str) -> bool {
        self.tags.as_deref().unwrap_or_default().iter().any(|x| x == t)
    }
    /// A full 64-hex snapshot id (what `snap_ids` greps for).
    pub fn full_id(&self) -> Option<&str> {
        (self.id.len() == 64 && self.id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).then_some(&self.id)
    }
}

/// A listing with no output at all is an error: restic --json always prints at least `[]`.
pub fn parse_snapshots(stdout: &[u8]) -> Result<Vec<Snapshot>> {
    let s = String::from_utf8_lossy(stdout);
    let s = s.trim();
    if s.is_empty() {
        bail!("no output");
    }
    serde_json::from_str(s).context("unparsable snapshot listing")
}

/// Full ids in restic's order (oldest first).
pub fn ids(snaps: &[Snapshot]) -> Vec<String> {
    snaps.iter().filter_map(|s| s.full_id().map(str::to_string)).collect()
}

/// `restic stats --json` -> `total_size` when it is an integer.
pub fn parse_stats_total(stdout: &[u8]) -> Option<serde_json::Number> {
    let v: serde_json::Value = serde_json::from_slice(stdout).ok()?;
    match v.get("total_size")? {
        serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.clone()),
        _ => None,
    }
}

pub fn parse_polynomial(stdout: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Cfg {
        chunker_polynomial: Option<String>,
    }
    serde_json::from_slice::<Cfg>(stdout).ok()?.chunker_polynomial.filter(|p| !p.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn parses_snapshots() {
        let j = format!(
            r#"[{{"time":"2026-01-01T00:00:00Z","tree":"t","paths":["/x"],"tags":["works"],"id":"{A}","short_id":"aaaaaaaa","summary":{{"data_added":10,"data_added_packed":4}}}},{{"id":"short","tags":null}}]"#
        );
        let s = parse_snapshots(j.as_bytes()).unwrap();
        assert_eq!(s.len(), 2);
        assert!(s[0].has_tag("works") && !s[1].has_tag("works"));
        assert_eq!(s[0].summary.as_ref().unwrap().data_added_packed, Some(4));
        assert_eq!(ids(&s), vec![A.to_string()]);
        assert!(parse_snapshots(b"").is_err());
        assert!(parse_snapshots(b" []\n").unwrap().is_empty());
        assert!(parse_snapshots(b"not json").is_err());
    }

    #[test]
    fn empty_listing_with_rc0_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("restic");
        std::fs::write(&bin, "#!/bin/sh\n[ -f \"$0.json\" ] && cat \"$0.json\"\nexit 0\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let r = Restic::new(bin.clone());
        let e = r.snapshots("/repo", None, &[], None).unwrap_err().to_string();
        assert_eq!(e, "no output");
        std::fs::write(d.path().join("restic.json"), "[]\n").unwrap();
        assert!(r.snapshots("/repo", None, &[], None).unwrap().is_empty());
    }

    #[test]
    fn parses_stats_and_config() {
        assert_eq!(parse_stats_total(br#"{"total_size":123,"total_file_count":1}"#).unwrap().as_u64(), Some(123));
        assert!(parse_stats_total(br#"{"total_size":1.5}"#).is_none());
        assert!(parse_stats_total(b"x").is_none());
        let cfg = b"{\n  \"version\": 2,\n  \"id\": \"x\",\n  \"chunker_polynomial\": \"3f9a1b\"\n}\n";
        assert_eq!(parse_polynomial(cfg).as_deref(), Some("3f9a1b"));
        assert_eq!(parse_polynomial(b""), None);
    }
}
