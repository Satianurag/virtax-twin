#![recursion_limit = "512"]
//! Virtax Twin core library: canonical JSON, Ed25519 helpers, RFC 6962-style
//! Merkle tree, hash-chained evidence ledger, and offline verification.
//!
//! The ledger format is specified in `docs/ledger.md`. Every public function
//! here is used by both the `twin` CLI and the integration tests.

pub mod anchor;
pub mod canonical;
pub mod coverage;
pub mod crypto;
pub mod guest;
pub mod incident;
pub mod ledger;
pub mod marker;
pub mod merkle;
pub mod p1;
pub mod scenario;
pub mod stages;
pub mod state;
pub mod time;
pub mod verify;
pub mod vx;
pub mod yara_x;
