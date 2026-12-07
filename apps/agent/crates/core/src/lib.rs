//! Shared pieces of the boot PC-side tools (`boot-agent`, `bak`): the boot-worker HTTP client pinned to
//! the production host, env/path helpers, and the `bak` building blocks (config, restic runner, child processes
//! with timeouts, flock, VM detection, the sync report contract).
pub mod config;
pub mod env;
pub mod http;
pub mod lock;
pub mod proc;
pub mod restic;
pub mod sync;
pub mod sys;
