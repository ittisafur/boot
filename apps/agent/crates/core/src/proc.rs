//! Child processes with a timeout (SIGTERM, then optionally SIGKILL after a grace period: `timeout -k`, or TERM only
//! like plain `timeout`) and forwarding of SIGTERM/SIGINT received by this process to the running child. Exit codes
//! follow the shell: 128+signal for a child killed by a signal, 124 when the timeout fired (137 when SIGKILL was
//! needed). A failed read of captured output makes the outcome failed, never a silent partial success.
use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

static CHILD: AtomicI32 = AtomicI32::new(0);
static SIGNALED: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_signal(sig: libc::c_int) {
    SIGNALED.store(sig, Ordering::SeqCst);
    let pid = CHILD.load(Ordering::SeqCst);
    // SAFETY: kill and _exit are async-signal-safe.
    unsafe {
        if pid > 0 {
            libc::kill(pid, sig);
        } else {
            libc::_exit(128 + sig);
        }
    }
}

/// Installs the SIGTERM/SIGINT handlers: with a child running the signal is passed on and this process exits
/// 128+signal once the child is gone; without one it exits at once.
pub fn forward_signals() {
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: plain sigaction with a handler that only touches atomics and async-signal-safe calls.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_signal as *const () as usize;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

/// `command -v name` for a bare name: the first executable regular file in PATH.
pub fn which(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let p = PathBuf::from(name);
        return is_executable(&p).then_some(p);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(name)).find(|p| is_executable(p))
}

pub fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

/// Where a child's stdout / stderr go.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Io {
    Inherit,
    Null,
    Capture,
}

/// What a finished child left behind.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Shell-style exit code (0 ok, 128+N signal, 124/137 timeout).
    pub rc: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

impl Outcome {
    pub fn ok(&self) -> bool {
        self.rc == 0
    }
}

/// A command to run with optional timeout and output capture.
pub struct Run {
    pub cmd: Command,
    pub timeout: Option<Duration>,
    /// Grace between SIGTERM and SIGKILL once the timeout fired; None = SIGTERM only, then wait for the child
    /// (coreutils `timeout` without `-k`).
    pub kill_after: Option<Duration>,
    pub stdout: Io,
    pub stderr: Io,
    /// Capture stdout and stderr interleaved into `stdout` (`2>&1`); overrides `stdout`/`stderr`.
    pub merged: bool,
    /// Send stdout and stderr to this file (`>>log 2>&1`); overrides everything above.
    pub output: Option<std::fs::File>,
    /// Send only stdout to this file (`>file`); stderr follows `stderr`.
    pub stdout_file: Option<std::fs::File>,
    /// Descriptors the child inherits (FD_CLOEXEC cleared in the child only), like a shell's `exec 8>file`.
    pub inherit_fds: Vec<std::os::fd::RawFd>,
    /// `nice -n 19 ionice -c3`: the child runs at the lowest CPU priority and in the idle I/O class.
    pub low_priority: bool,
}

impl Run {
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            cmd: Command::new(program),
            timeout: None,
            kill_after: Some(Duration::from_secs(10)),
            stdout: Io::Inherit,
            stderr: Io::Inherit,
            merged: false,
            output: None,
            stdout_file: None,
            inherit_fds: Vec::new(),
            low_priority: false,
        }
    }

    /// `nice -n 19 ionice -c3` for the child (best effort: a refused priority change does not stop it).
    pub fn low_priority(mut self) -> Self {
        self.low_priority = true;
        self
    }

    /// The child's working directory.
    pub fn current_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.cmd.current_dir(dir);
        self
    }

    /// Grace before SIGKILL once the timeout fired (None: TERM only, then wait).
    pub fn kill_after(mut self, k: Option<Duration>) -> Self {
        self.kill_after = k;
        self
    }

    /// Lets the child inherit `fd` (which must stay open in this process until the child is spawned).
    pub fn inherit_fd(mut self, fd: std::os::fd::RawFd) -> Self {
        self.inherit_fds.push(fd);
        self
    }

    /// `>>file 2>&1` for a file already opened for appending.
    pub fn output_to(mut self, f: std::fs::File) -> Self {
        self.output = Some(f);
        self
    }

    /// `>file` for stdout only.
    pub fn stdout_to(mut self, f: std::fs::File) -> Self {
        self.stdout_file = Some(f);
        self
    }

    /// stdin from /dev/null.
    pub fn no_stdin(mut self) -> Self {
        self.cmd.stdin(Stdio::null());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.cmd.args(args);
        self
    }

    pub fn env(mut self, k: impl AsRef<OsStr>, v: impl AsRef<OsStr>) -> Self {
        self.cmd.env(k, v);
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

    /// Runs to completion. Err only when the program cannot be started.
    pub fn run(mut self) -> std::io::Result<Outcome> {
        let mut merged_reader = None;
        if let Some(f) = self.output.take() {
            self.cmd.stdout(f.try_clone()?).stderr(f);
        } else if self.merged {
            let (r, w) = std::io::pipe()?;
            self.cmd.stdout(w.try_clone()?).stderr(w);
            merged_reader = Some(r);
        } else {
            match self.stdout_file.take() {
                Some(f) => self.cmd.stdout(f),
                None => self.cmd.stdout(stdio(self.stdout)),
            };
            self.cmd.stderr(stdio(self.stderr));
        }
        if !self.inherit_fds.is_empty() || self.low_priority {
            use std::os::unix::process::CommandExt;
            let fds = self.inherit_fds.clone();
            let low = self.low_priority;
            // SAFETY: only fcntl, setpriority and the raw ioprio_set syscall (all async-signal-safe) run between fork
            // and exec.
            unsafe {
                self.cmd.pre_exec(move || {
                    for &fd in &fds {
                        if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    if low {
                        libc::setpriority(libc::PRIO_PROCESS, 0, 19);
                        // IOPRIO_WHO_PROCESS = 1, IOPRIO_CLASS_IDLE = 3 in the class bits (<< 13)
                        libc::syscall(libc::SYS_ioprio_set, 1, 0, 3 << 13);
                    }
                    Ok(())
                });
            }
        }
        let stderr_captured = self.merged || (self.output.is_none() && self.stderr == Io::Capture);
        let mut child = self.cmd.spawn()?;
        // the Command still holds the parent's copies of the merged pipe's write end: drop them so EOF arrives
        drop(self.cmd);
        CHILD.store(child.id() as i32, Ordering::SeqCst);
        let out_t = merged_reader.map(reader_thread).or_else(|| child.stdout.take().map(reader_thread));
        let err_t = child.stderr.take().map(reader_thread);
        let (status, timed_out, killed) = wait(&mut child, self.timeout, self.kill_after);
        CHILD.store(0, Ordering::SeqCst);
        let mut notes: Vec<String> = Vec::new();
        let mut collect = |t: Option<std::thread::JoinHandle<std::io::Result<Vec<u8>>>>, what: &str| -> Vec<u8> {
            match t.map(|t| t.join()) {
                None => Vec::new(),
                Some(Ok(Ok(buf))) => buf,
                Some(Ok(Err(e))) => {
                    notes.push(format!("reading the child's {what} failed: {e}"));
                    Vec::new()
                }
                Some(Err(_)) => {
                    notes.push(format!("reading the child's {what} panicked"));
                    Vec::new()
                }
            }
        };
        let stdout = collect(out_t, "output");
        let mut stderr = collect(err_t, "error output");
        let sig = SIGNALED.load(Ordering::SeqCst);
        if sig != 0 {
            std::process::exit(128 + sig);
        }
        let rc = read_failed_rc(if timed_out { if killed { 137 } else { 124 } } else { shell_rc(status) }, &notes);
        if !notes.is_empty() {
            for n in &notes {
                if !stderr_captured {
                    eprintln!("warn: {n}");
                }
                stderr.extend_from_slice(format!("{n}\n").as_bytes());
            }
        }
        Ok(Outcome { rc, stdout, stderr, timed_out })
    }
}

fn stdio(io: Io) -> Stdio {
    match io {
        Io::Inherit => Stdio::inherit(),
        Io::Null => Stdio::null(),
        Io::Capture => Stdio::piped(),
    }
}

/// Captured output that could not be read completely is a failure: rc 0 becomes 1.
fn read_failed_rc(rc: i32, notes: &[String]) -> i32 {
    if rc == 0 && !notes.is_empty() {
        1
    } else {
        rc
    }
}

fn reader_thread<R: Read + Send + 'static>(mut r: R) -> std::thread::JoinHandle<std::io::Result<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        r.read_to_end(&mut buf)?;
        Ok(buf)
    })
}

fn wait(child: &mut Child, timeout: Option<Duration>, kill_after: Option<Duration>) -> (Option<ExitStatus>, bool, bool) {
    let Some(timeout) = timeout else {
        return (child.wait().ok(), false, false);
    };
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(s)) => return (Some(s), false, false),
            Ok(None) => {}
            Err(_) => return (None, false, false),
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now())));
    }
    // SAFETY: signalling our own, not yet reaped child.
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let Some(kill_after) = kill_after else {
        return (child.wait().ok(), true, false);
    };
    let grace = Instant::now() + kill_after;
    loop {
        if let Ok(Some(s)) = child.try_wait() {
            return (Some(s), true, false);
        }
        if Instant::now() >= grace {
            let _ = child.kill();
            return (child.wait().ok(), true, true);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn shell_rc(status: Option<ExitStatus>) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    match status {
        Some(s) => s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0)),
        None => 1,
    }
}

/// Last non-empty line of command output, cut to `max` bytes (`tail -n1 | cut -c1-120`).
pub fn last_line(out: &[u8], max: usize) -> String {
    let s = String::from_utf8_lossy(out);
    let line = s.trim_end_matches('\n').rsplit('\n').next().unwrap_or("");
    let mut end = line.len().min(max);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    line[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_and_exit_codes() {
        let o = Run::new("sh").args(["-c", "echo out; echo err >&2; exit 3"]).io(Io::Capture, Io::Capture).run().unwrap();
        assert_eq!((o.rc, o.stdout.as_slice(), o.stderr.as_slice()), (3, &b"out\n"[..], &b"err\n"[..]));
        let o = Run::new("sh").args(["-c", "echo a; echo b >&2"]).merged().run().unwrap();
        assert_eq!(String::from_utf8_lossy(&o.stdout), "a\nb\n");
        let o = Run::new("sh").args(["-c", "kill -TERM $$"]).run().unwrap();
        assert_eq!(o.rc, 143);
        assert!(Run::new("/nonexistent/bin").run().is_err());
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("log");
        std::fs::write(&log, "head\n").unwrap();
        let f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        let o = Run::new("sh").args(["-c", "echo a; echo b >&2; exit 4"]).output_to(f).no_stdin().run().unwrap();
        assert_eq!(o.rc, 4);
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "head\na\nb\n");
    }

    #[test]
    fn timeout_terms_then_kills() {
        let t = Instant::now();
        let o = Run::new("sleep").args(["5"]).timeout(Some(Duration::from_millis(200))).run().unwrap();
        assert!(o.timed_out && o.rc == 124 && t.elapsed() < Duration::from_secs(3));
        let mut r = Run::new("sh").args(["-c", "trap '' TERM; sleep 5"]).timeout(Some(Duration::from_millis(200)));
        r.kill_after = Some(Duration::from_millis(200));
        let o = r.run().unwrap();
        assert!(o.timed_out && o.rc == 137);
    }

    #[test]
    fn timeout_without_kill_after_only_terms_and_waits() {
        // TERM is ignored for ~1 s, then the child exits on its own: no SIGKILL, rc 124 like `timeout`
        let t = Instant::now();
        let o = Run::new("sh")
            .args(["-c", "trap 'sleep 1; exit 0' TERM; sleep 5 & wait"])
            .timeout(Some(Duration::from_millis(200)))
            .kill_after(None)
            .run()
            .unwrap();
        assert!(o.timed_out && o.rc == 124, "{o:?}");
        assert!(t.elapsed() >= Duration::from_millis(1100), "waited for the child");
    }

    #[test]
    fn inherited_fd_survives_exec_only_when_asked() {
        use std::os::fd::AsRawFd;
        let d = tempfile::tempdir().unwrap();
        let f = std::fs::File::create(d.path().join("x")).unwrap();
        let fd = f.as_raw_fd();
        let probe = format!("[ -e /proc/self/fd/{fd} ] && echo open || echo closed");
        let o = Run::new("sh").args(["-c", &probe]).io(Io::Capture, Io::Null).run().unwrap();
        assert_eq!(o.stdout, b"closed\n");
        let o = Run::new("sh").args(["-c", &probe]).io(Io::Capture, Io::Null).inherit_fd(fd).run().unwrap();
        assert_eq!(o.stdout, b"open\n");
        // still close-on-exec in this process: other children do not get it
        let o = Run::new("sh").args(["-c", &probe]).io(Io::Capture, Io::Null).run().unwrap();
        assert_eq!(o.stdout, b"closed\n");
    }

    #[test]
    fn low_priority_and_current_dir() {
        let d = tempfile::tempdir().unwrap();
        let o = Run::new("sh")
            .args(["-c", "pwd; cut -d' ' -f19 /proc/self/stat"])
            .current_dir(d.path())
            .low_priority()
            .io(Io::Capture, Io::Null)
            .run()
            .unwrap();
        let out = String::from_utf8_lossy(&o.stdout).into_owned();
        let mut lines = out.lines();
        assert_eq!(Path::new(lines.next().unwrap()), std::fs::canonicalize(d.path()).unwrap());
        assert_eq!(lines.next(), Some("19"), "niceness");
    }

    #[test]
    fn read_errors_fail_the_outcome() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("boom"))
            }
        }
        assert!(reader_thread(Broken).join().unwrap().is_err());
        assert_eq!(read_failed_rc(0, &["x".into()]), 1);
        assert_eq!(read_failed_rc(3, &["x".into()]), 3);
        assert_eq!(read_failed_rc(0, &[]), 0);
    }

    #[test]
    fn last_line_cuts() {
        assert_eq!(last_line(b"a\nb\n\n", 120), "b");
        assert_eq!(last_line(b"", 120), "");
        assert_eq!(last_line("xé".as_bytes(), 2), "x");
    }
}
