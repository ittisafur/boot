//! boot-agent library. `tabs` (extraction from browser session files) and `browse` (age encryption, keygen,
//! upload to boot-worker /browse/*) are developed independently; the CLI in main.rs wires them together.
pub mod browse;
pub mod tabs;
