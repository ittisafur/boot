//! `bak`: local-first restic backups. Rust port of the bash `bak` (dotfiles), one command at a time. Ported here:
//! `push`, `report [--dry-run]`, `pending-bytes`, `shutdown-push`, and the Rust-only `verify` (local
//! `check --read-data`) and `heal` (repair damaged local data from the sources, then the remote). Everything else is
//! handed to the bash implementation named by `BAK_SH` (with `BAK_SH_FALLBACK=1`, so the dotfiles shim cannot bounce
//! it back here).
//! Same state files, formats, flock files, messages and exit codes as bash.
mod ctx;
mod heal;
mod pending;
mod push;
mod report;
mod tagcache;
mod verify;

use boot_core::config::{env_file_path, hostname, Config, Env};
use ctx::{Ctx, Hooks};
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;

/// Environment plus the env file (`BAK_*` only, never overriding the environment). Added keys are exported to
/// child processes like bash's `export`.
fn load_env() -> Env {
    let mut env = Env::from_process();
    let home = env.get("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    if let Ok(content) = std::fs::read(env_file_path(&env, &home)) {
        for (k, v) in env.merge_env_file(&String::from_utf8_lossy(&content)) {
            std::env::set_var(k, v);
        }
    }
    env
}

fn die(e: anyhow::Error) -> ! {
    eprintln!("error: {e:#}");
    std::process::exit(1);
}

/// Hands the whole argv (bytes unchanged, UTF-8 or not) to the bash implementation.
fn fallback(cfg: &Config, cmd: &str, args: &[OsString]) -> ! {
    match &cfg.bak_sh {
        Some(sh) if !cfg.env.is_one("BAK_SH_FALLBACK") => {
            let e = std::process::Command::new(sh).args(args).env("BAK_SH_FALLBACK", "1").exec();
            eprintln!("bak: cannot run {}: {e}", sh.display());
            std::process::exit(126);
        }
        _ => {
            eprintln!("bak: {cmd} is not ported yet and no bash fallback (BAK_SH) is set");
            std::process::exit(2);
        }
    }
}

/// BAK_SH must not be this very binary (it would exec itself forever with BAK_SH_FALLBACK=1 lost on the way).
fn refuse_self_bak_sh(cfg: &mut Config) {
    let Some(sh) = &cfg.bak_sh else { return };
    let me = std::env::current_exe().and_then(std::fs::canonicalize);
    if let (Ok(sh_real), Ok(me)) = (std::fs::canonicalize(sh), me) {
        if sh_real == me {
            ctx::warn(&format!("BAK_SH ({}) is this bak binary itself, ignoring it", sh.display()));
            cfg.bak_sh = None;
        }
    }
}

fn main() {
    // everything bak writes (state, locks, logs) is private to this user
    // SAFETY: umask has no failure mode.
    unsafe { libc::umask(0o077) };
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    // the installers compare this with the release pin; it needs no config, state or bash
    if args.len() == 1 && matches!(args[0].to_str(), Some("--version" | "-V")) {
        println!("bak {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    // a non-UTF-8 subcommand is never one of ours: it goes to bash as-is
    let cmd = args.first().map(|a| a.to_string_lossy().into_owned()).unwrap_or_else(|| "help".to_string());
    let ported = args.first().and_then(|a| a.to_str()).is_some_and(|c| matches!(c, "push" | "report" | "pending-bytes" | "shutdown-push" | "verify" | "heal"));
    let mut cfg = Config::new(load_env(), hostname);
    refuse_self_bak_sh(&mut cfg);
    if !ported {
        fallback(&cfg, &cmd, &args);
    }
    // report's only arguments are ASCII flags: anything else is a usage error there
    let rest: Vec<String> = args.iter().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    boot_core::proc::forward_signals();
    let mut ctx = Ctx::new(cfg, Hooks::real());
    let rc = match cmd.as_str() {
        "push" => {
            let lp0 = ctx.stamp("last-push.ts");
            let prc = push::cmd_push(&mut ctx).unwrap_or_else(|e| die(e));
            // `cmd_report || true`: the report never changes push's exit code
            if let Err(e) = report::cmd_report(&mut ctx, &[]) {
                ctx::warn(&format!("status report: {e:#}"));
            }
            if prc == 0 && ctx.stamp("last-push.ts") != lp0 {
                push::browse_hook(&ctx);
            }
            prc
        }
        "report" => report::cmd_report(&mut ctx, &rest).unwrap_or_else(|e| die(e)),
        "pending-bytes" => pending::cmd_pending_bytes(&mut ctx).unwrap_or_else(|e| die(e)),
        "shutdown-push" => pending::cmd_shutdown_push(&mut ctx).unwrap_or_else(|e| die(e)),
        "verify" => verify::cmd_verify(&mut ctx).unwrap_or_else(|e| die(e)),
        "heal" => heal::cmd_heal(&mut ctx).unwrap_or_else(|e| die(e)),
        _ => unreachable!(),
    };
    std::process::exit(rc);
}
