//! Meldkin Desktop Client library: paths, security primitives, and MCP tool execution.

pub mod config;
pub mod dashboard;
pub mod paths;
pub mod project_memory;
pub mod relay_client;
pub mod security;
pub mod skill_packs;
pub mod tools;
#[cfg(target_os = "windows")]
pub mod tray;
pub mod updater;
