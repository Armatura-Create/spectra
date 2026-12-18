//! Shared, platform-independent types and primitives of the SPECTRA protocol.
//!
//! Normative description: `docs/DESIGN.md` §11–12 (later `spec/PROTOCOL.md`).
//! Everything here must build and be tested on any OS: no Windows dependencies.

pub mod common;
pub mod events;
pub mod jcs;
pub mod problem;
pub mod report;
pub mod rules;
pub mod schema;
pub mod session;
pub mod session_source;
pub mod signing;

/// Protocol version spoken by this client (`MAJOR.MINOR`, D22).
pub const PROTOCOL_VERSION: &str = "1.0";

/// Request header carrying [`PROTOCOL_VERSION`].
pub const HEADER_PROTOCOL: &str = "Spectra-Protocol";
