//! boot-worker /browse/* client. Lives in `boot_core::http`; re-exported here so existing paths keep working.
pub use boot_core::http::{check_base_url, resolve_base_url, Client, HttpClient, ListItem, DEFAULT_BOOT_URL};
