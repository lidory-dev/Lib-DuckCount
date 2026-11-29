//! DuckCount's fingerprints of its users' identities: those
//! [`signatures::fingerprint`](crate::cryptography::signatures::fingerprint)
//! renders, under [`FINGERPRINT_DOMAIN`].

pub use crate::cryptography::signatures::fingerprint::{fingerprint, safety_number};

/// DuckCount's domain separator of a fingerprint, so a fingerprint can never
/// collide with any other hash this crate computes over the same bytes.
pub const FINGERPRINT_DOMAIN: &[u8] = b"DuckCount MLS identity fingerprint v1";
