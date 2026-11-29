//! The MLS id of a group, derived from what names the group rather than
//! chosen by whoever creates it.
//!
//! A client keeps every group in one store, keyed by that id, and refuses a
//! Welcome to a group it holds or held, see
//! [`MlsClient::join_group`](crate::cryptography::mls::client::MlsClient::join_group).
//! MLS leaves the id to the creator, and every member reads it. Were it
//! chosen, any of them could take a group's id first with a group of their
//! own, a contact request say, which a client joins from anybody, and leave
//! the real group unjoinable on that device for good. Derived, a Welcome is
//! accepted only as the group its id was derived for, and a channel or a
//! contact request can never take the id of a group the API holds:
//!
//! * A group the DuckCount API holds takes it from the UUID it is created
//!   under: SHA3-256 of [`SERVER_GROUP_DOMAIN`] and the UUID. The API never
//!   lets two groups share a UUID, and derives each from its creator's, see
//!   [`group_uuid`](crate::cryptography::group_uuid), so nobody but its
//!   creator can have the API hold another group under its UUID, even once it
//!   is deleted.
//! * Any other, a direct channel or a contact request, takes it from a nonce
//!   its creator draws, which its Welcome carries in a GroupInfo extension,
//!   [`CHANNEL_NONCE_EXTENSION`]: SHA3-256 of [`CHANNEL_DOMAIN`] and the nonce.
//!
//! A joiner checks the id against the one derived for the group it expects,
//! see [`GroupIdScheme::check`], before anything looks the group up. The two
//! domains never meet, so no channel lands on the id of a group the API
//! holds, and no Welcome is taken for one to a group under a UUID its id was
//! not derived from.
//!
//! Derivation binds only the group the API holds: what it leaves open is the
//! id of a group the API holds being anybody's to derive who knows its UUID,
//! which every one of its invitees does. Such a member can create a group of
//! their own under that UUID, with
//! [`MlsClient::create_group`](crate::cryptography::mls::client::MlsClient::create_group),
//! and post its Welcome to the group's members, which the API lets any member
//! do: its id is the real group's, and [`GroupIdScheme::check`] lets it
//! through. Which Welcome to such a group a joiner takes is the host's to
//! decide, see [`MlsClient::join_group`](crate::cryptography::mls::client::MlsClient::join_group).

use lidory_crypto_core::hashing::group_id::{nonce_group_id, server_group_id};
use lidory_crypto_core::signatures::error::MlsError;
use mls_rs::extension::ExtensionType;
use mls_rs::{Extension, ExtensionList};
use rand::RngCore;
use rand::rngs::OsRng;

/// Domain separator of the id of a group the DuckCount API holds.
///
/// It differs from [`CHANNEL_DOMAIN`] before either ends, so the bytes hashed
/// for a group are never those hashed for a channel, and nothing follows it
/// but the one value, so no two values hash the same bytes.
const SERVER_GROUP_DOMAIN: &[u8] = b"DuckCount MLS group id v1";

/// Domain separator of the id of a group the DuckCount API holds no UUID for.
const CHANNEL_DOMAIN: &[u8] = b"DuckCount MLS channel id v1";

/// Length of the nonce a channel's id is derived from, in bytes.
const CHANNEL_NONCE_LENGTH: usize = 32;

/// The GroupInfo extension the Welcome to a channel carries its nonce in.
///
/// Signed and encrypted with the rest of the GroupInfo, and read by the
/// joiner alone, as [`WELCOME_PAYLOAD_EXTENSION`] is, whose range it shares
/// for the same reason.
///
/// [`WELCOME_PAYLOAD_EXTENSION`]: crate::cryptography::mls::invitation::WELCOME_PAYLOAD_EXTENSION
pub const CHANNEL_NONCE_EXTENSION: ExtensionType = ExtensionType::new(0xF0DD);

/// How DuckCount derives the ids of its groups: a group the DuckCount API
/// holds under `SERVER_GROUP_DOMAIN`, a channel under `CHANNEL_DOMAIN`, from
/// a nonce of `CHANNEL_NONCE_LENGTH` bytes carried in
/// [`CHANNEL_NONCE_EXTENSION`].
pub const DUCKCOUNT_GROUP_IDS: GroupIdScheme = GroupIdScheme {
    server_domain: SERVER_GROUP_DOMAIN,
    nonce_domain: CHANNEL_DOMAIN,
    nonce_extension: CHANNEL_NONCE_EXTENSION,
    nonce_length: CHANNEL_NONCE_LENGTH,
};

/// How a product derives the MLS ids of its groups: from the UUID its server
/// holds a group under, or, for a group the server holds none for, from a
/// nonce its creator draws, which the Welcome's GroupInfo carries to joiners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupIdScheme {
    /// Domain separator of the id of a group the server holds.
    pub server_domain: &'static [u8],
    /// Domain separator of the id of a group derived from a nonce, differing
    /// from `server_domain` before either ends.
    pub nonce_domain: &'static [u8],
    /// The GroupInfo extension a Welcome carries the nonce in.
    pub nonce_extension: ExtensionType,
    /// Length of the nonce a new group's id is derived from, in bytes.
    pub nonce_length: usize,
}

impl GroupIdScheme {
    /// The id of the group the server holds under `group_uuid`, in
    /// canonical hyphenated lowercase form, as the server writes it.
    pub fn server_group_id(&self, group_uuid: &str) -> Vec<u8> {
        server_group_id(self.server_domain, group_uuid)
    }

    /// The id of the group whose creator drew `nonce`.
    pub fn nonce_group_id(&self, nonce: &[u8]) -> Vec<u8> {
        nonce_group_id(self.nonce_domain, nonce)
    }

    /// The id of a new group, the one the server is to hold under
    /// `group_uuid`, or one derived from a nonce drawn now when there is
    /// none, and the GroupInfo extensions its Welcome needs for a joiner to
    /// check it.
    pub fn new_mls_group_id(&self, group_uuid: Option<&str>) -> (Vec<u8>, ExtensionList) {
        match group_uuid {
            Some(group_uuid) => (self.server_group_id(group_uuid), ExtensionList::default()),
            None => {
                let mut nonce = vec![0u8; self.nonce_length];
                OsRng.fill_bytes(&mut nonce);

                let group_id = self.nonce_group_id(&nonce);
                let extensions = [Extension::new(self.nonce_extension, nonce)]
                    .into_iter()
                    .collect();

                (group_id, extensions)
            }
        }
    }

    /// Checks that `group_id`, the id of the group a Welcome is for, is the
    /// one derived for the group the host expects it to be: the group the
    /// server holds under `expected_group_uuid`, or, with none, one derived
    /// from the nonce the Welcome's GroupInfo `extensions` carry.
    ///
    /// # Errors
    ///
    /// * `MlsError::UnexpectedGroupId` - If it is not.
    pub fn check(
        &self,
        group_id: &[u8],
        expected_group_uuid: Option<&str>,
        extensions: &ExtensionList,
    ) -> Result<(), MlsError> {
        let expected = match expected_group_uuid {
            Some(group_uuid) => self.server_group_id(group_uuid),
            None => match extensions.get(self.nonce_extension) {
                Some(nonce) => self.nonce_group_id(&nonce.extension_data),
                None => return Err(MlsError::UnexpectedGroupId),
            },
        };

        if group_id != expected.as_slice() {
            return Err(MlsError::UnexpectedGroupId);
        }

        Ok(())
    }

    /// Refuses the GroupInfo `extensions` a product hands the members a
    /// Welcome adds if one is of the type the nonce travels in: set after the
    /// nonce, it would replace it, and a joiner would read it as the nonce.
    ///
    /// # Errors
    ///
    /// * `MlsError::ProtocolFailed` - If one is.
    pub fn check_group_info_extensions(&self, extensions: &ExtensionList) -> Result<(), MlsError> {
        if extensions.has_extension(self.nonce_extension) {
            return Err(MlsError::ProtocolFailed(
                "A GroupInfo extension cannot be of the group id nonce's type.".to_string(),
            ));
        }

        Ok(())
    }
}
