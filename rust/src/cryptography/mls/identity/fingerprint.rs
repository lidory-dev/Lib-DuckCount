//! DuckCount's fingerprints of its users' identities: those
//! [`signatures::fingerprint`](lidory_crypto_core::signatures::fingerprint)
//! renders, under [`FINGERPRINT_DOMAIN`].

/// DuckCount's domain separator of a fingerprint, so a fingerprint can never
/// collide with any other hash this crate computes over the same bytes.
pub const FINGERPRINT_DOMAIN: &[u8] = b"DuckCount MLS identity fingerprint v1";
