//! The host's payload a Welcome carries to the members it adds, see
//! [`WELCOME_PAYLOAD_EXTENSION`].
//!
//! The invitees' key packages, and the one Welcome a commit adds them with,
//! which the DuckCount API hands to each, are checked as
//! [`invitation`](lidory_crypto_core::mls::invitation) says.

use mls_rs::extension::ExtensionType;
use mls_rs::{Extension, ExtensionList};

/// The GroupInfo extension a Welcome carries the host's payload in, see
/// [`MlsClient::create_group`].
///
/// A GroupInfo travels inside the Welcome encrypted under a secret of the
/// epoch it opens, and signed by the member who wrote it, so the payload is
/// both without this library doing anything more. That secret is held by the
/// members the Welcome adds and by those already in the group at that epoch,
/// who have it from the Commit, which at creation is only the creator. It is
/// in the private-use range of RFC 9420
/// (0xF000 to 0xFFFF), as what it carries is DuckCount's own, and needs no
/// member to list it among their capabilities: those only cover the extensions
/// of the group context and of leaves, which every member has to understand,
/// not those of a GroupInfo, which only the joiner reads.
///
/// [`MlsClient::create_group`]: crate::cryptography::mls::client::MlsClient::create_group
pub const WELCOME_PAYLOAD_EXTENSION: ExtensionType = ExtensionType::new(0xF0DC);

/// The GroupInfo extensions carrying `payload`, none when there is none.
pub fn welcome_payload_extensions(payload: Option<Vec<u8>>) -> ExtensionList {
    payload
        .map(|payload| Extension::new(WELCOME_PAYLOAD_EXTENSION, payload))
        .into_iter()
        .collect()
}

/// The payload a Welcome carried in the GroupInfo `extensions` it held.
pub fn welcome_payload(extensions: &ExtensionList) -> Option<Vec<u8>> {
    extensions
        .get(WELCOME_PAYLOAD_EXTENSION)
        .map(|extension| extension.extension_data)
}
