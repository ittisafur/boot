//! Host facts and desktop notifications, as the bash script gets them.
use crate::proc::{which, Io, Run};

/// `in_vm`: `systemd-detect-virt --quiet` from PATH succeeds (tests stub it, e.g. with FAKE_VIRT).
pub fn in_vm() -> bool {
    which("systemd-detect-virt").is_some()
        && Run::new("systemd-detect-virt").args(["--quiet"]).run().map(|o| o.ok()).unwrap_or(false)
}

/// `notify-send -u critical <summary> <body>`, best effort and silent.
pub fn notify_critical(summary: &str, body: &str) {
    if which("notify-send").is_none() {
        return;
    }
    let _ = Run::new("notify-send").args(["-u", "critical", summary, body]).io(Io::Null, Io::Null).run();
}
