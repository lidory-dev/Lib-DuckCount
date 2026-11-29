//! MLS group ids derived rather than chosen: SHA3-256 of a domain separator,
//! then of what names the group, with nothing in between.

use sha3::{Digest, Sha3_256};

/// The id of the group a server holds under `group_uuid`, derived under
/// `domain` from the UUID's text, in canonical hyphenated lowercase form, as
/// the server writes it.
pub fn server_group_id(domain: &[u8], group_uuid: &str) -> Vec<u8> {
    Sha3_256::new()
        .chain_update(domain)
        .chain_update(group_uuid.as_bytes())
        .finalize()
        .to_vec()
}

/// The id of the group whose creator drew `nonce`, derived under `domain`.
pub fn nonce_group_id(domain: &[u8], nonce: &[u8]) -> Vec<u8> {
    Sha3_256::new()
        .chain_update(domain)
        .chain_update(nonce)
        .finalize()
        .to_vec()
}
