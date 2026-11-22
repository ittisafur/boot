use anyhow::{bail, Context, Result};
use boot_agent::browse::client::{resolve_base_url, Client, HttpClient, ListItem};
use boot_agent::browse::{crypto, push};
use boot_agent::tabs::{self, BrowseTabsDoc};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "boot-agent", version, about = "PC-side agent for boot")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate an age identity; writes only the public recipient, prints the SECRET identity once to stdout.
    Keygen {
        #[arg(long)]
        recipient_file: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    /// Print the BrowseTabsDoc JSON for a tabs staging dir (debug aid).
    TabsJson {
        #[arg(long)]
        stage: PathBuf,
        #[arg(long)]
        host: Option<String>,
    },
    /// Extract tabs, encrypt with age, upload to boot-worker, garbage-collect old keys.
    BrowsePush {
        #[arg(long)]
        stage: Option<PathBuf>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value_t = 365)]
        keep_days: i64,
    },
}

fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}

fn env_path(var: &str, default: impl FnOnce() -> PathBuf) -> PathBuf {
    std::env::var_os(var).filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(default)
}

fn recipient_path() -> PathBuf {
    env_path("BOOT_AGENT_RECIPIENT_FILE", || home().join(".tokens/.browse_recipient"))
}

fn token_path() -> PathBuf {
    env_path("BOOT_AGENT_TOKEN_FILE", || home().join(".tokens/.boot"))
}

fn state_dir() -> PathBuf {
    env_path("BAK_STATE_DIR", || home().join(".local/state/bak"))
}

/// Hostname restricted to the object-key charset.
fn default_host() -> String {
    let raw = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "pc".into());
    sanitize_host(&raw)
}

fn sanitize_host(s: &str) -> String {
    let h: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '-' }).collect();
    let h = h.trim_matches('.').replace("..", "-");
    if h.is_empty() { "pc".into() } else { h.chars().take(64).collect() }
}

/// Used for --dry-run: any network use is a bug.
struct NoNetwork;
impl Client for NoNetwork {
    fn put(&self, _: &str, _: &[u8]) -> Result<()> {
        bail!("network disabled in dry-run")
    }
    fn delete(&self, _: &str) -> Result<()> {
        bail!("network disabled in dry-run")
    }
    fn list(&self, _: &str) -> Result<Vec<ListItem>> {
        bail!("network disabled in dry-run")
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn main() {
    if let Err(e) = run() {
        eprintln!("boot-agent: error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Keygen { recipient_file, force } => {
            let path = recipient_file.unwrap_or_else(recipient_path);
            let (secret, recipient) = crypto::generate_identity();
            crypto::write_recipient_file(&path, &recipient, force)?;
            eprintln!("Public recipient written to {} (mode 0600).", path.display());
            eprintln!("The SECRET identity below is shown ONCE and is not stored anywhere.");
            eprintln!("Save it in your password manager and paste it on the phone Unlock screen.");
            println!("{secret}");
            Ok(())
        }
        Cmd::TabsJson { stage, host } => {
            let tabs = tabs::extract_dir(&stage)?;
            let profiles = tabs::profiles::resolve(&tabs, &home());
            let doc = BrowseTabsDoc { version: 1, host: host.unwrap_or_else(default_host), captured_ts: now(), tabs, profiles };
            println!("{}", serde_json::to_string_pretty(&doc)?);
            Ok(())
        }
        Cmd::BrowsePush { stage, host, dry_run, keep_days } => {
            let state = state_dir();
            let stage = stage.unwrap_or_else(|| state.join("tabs-stage"));
            let host = sanitize_host(&host.unwrap_or_else(default_host));

            let recipient = match crypto::read_recipient(&recipient_path())? {
                Some(r) => r,
                None => {
                    eprintln!("boot-agent: browse-push skipped: no recipient file (run `boot-agent keygen`)");
                    return Ok(());
                }
            };
            let token = if dry_run {
                String::new()
            } else {
                match std::fs::read_to_string(token_path()) {
                    Ok(t) if !t.trim().is_empty() => t,
                    _ => {
                        eprintln!("boot-agent: browse-push skipped: no token file");
                        return Ok(());
                    }
                }
            };

            let tabs = tabs::extract_dir(&stage).with_context(|| format!("extracting tabs from {}", stage.display()))?;
            if tabs.is_empty() {
                eprintln!("boot-agent: browse-push skipped: no tabs found in {}", stage.display());
                return Ok(());
            }
            let opts = push::PushOpts { host, state_dir: state, keep_days, dry_run, home: home() };
            let rep = if dry_run {
                push::push(&NoNetwork, &recipient, tabs, &opts, now())?
            } else {
                let allow = std::env::var("BOOT_AGENT_ALLOW_URL_OVERRIDE").map(|v| v == "1").unwrap_or(false);
                let client = HttpClient::new(&resolve_base_url()?, &token, allow)?;
                push::push(&client, &recipient, tabs, &opts, now())?
            };
            if dry_run {
                println!("[dry-run] would upload {} ({} bytes ciphertext)", rep.key, rep.size);
                if rep.skipped_unchanged {
                    println!("[dry-run] (tab set unchanged since last upload; would skip)");
                }
                if let Some(n) = rep.would_delete_note {
                    println!("[dry-run] {n}; would delete keys of this host older than {keep_days} days");
                }
            } else if rep.uploaded {
                println!("uploaded {} ({} bytes)", rep.key, rep.size);
            } else {
                println!("unchanged, skipped {}", rep.key);
            }
            for k in &rep.deleted {
                println!("deleted {k}");
            }
            Ok(())
        }
    }
}
