//! Environment and path helpers shared by the PC-side tools.
use std::path::PathBuf;

/// `$HOME`, or `.` if unset.
pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}

/// The path in env var `var` if set and non-empty, else `default()`.
pub fn env_path(var: &str, default: impl FnOnce() -> PathBuf) -> PathBuf {
    std::env::var_os(var).filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(default)
}

/// `BAK_STATE_DIR`, default `~/.local/state/bak`.
pub fn state_dir() -> PathBuf {
    env_path("BAK_STATE_DIR", || home().join(".local/state/bak"))
}

/// Hostname restricted to the object-key charset.
pub fn default_host() -> String {
    let raw = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "pc".into());
    sanitize_host(&raw)
}

pub fn sanitize_host(s: &str) -> String {
    let h: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '-' }).collect();
    let h = h.trim_matches('.').replace("..", "-");
    if h.is_empty() { "pc".into() } else { h.chars().take(64).collect() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_host_keeps_key_charset() {
        assert_eq!(sanitize_host("my-pc.local"), "my-pc.local");
        assert_eq!(sanitize_host("a/b c"), "a-b-c");
        assert_eq!(sanitize_host("..x..y.."), "x-y");
        assert_eq!(sanitize_host(""), "pc");
        assert_eq!(sanitize_host("..."), "pc");
        assert_eq!(sanitize_host(&"h".repeat(100)).len(), 64);
    }
}
