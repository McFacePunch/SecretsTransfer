//! SecretsTransfer: end-to-end encrypted, expiring secret and file sharing.
//!
//! The browser encrypts; this server is a rate-limited, expiring ciphertext
//! store that counts reads. It never sees plaintext or decryption keys.

mod api;
pub mod app;
pub mod assets;
pub mod config;
pub mod limits;
pub mod listeners;
pub mod server;
pub mod store;
pub mod telemetry;
pub mod tls;
pub mod types;

/// Crate version, as printed by `--version` and reported in the `startup` event.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
