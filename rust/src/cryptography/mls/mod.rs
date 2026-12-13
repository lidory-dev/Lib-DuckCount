//! Messaging Layer Security (RFC 9420) group messaging.
//!
//! DuckCount groups are MLS groups. The server relays Welcomes, Commits and
//! application messages as opaque ciphertext and never holds group secrets;
//! every cryptographic decision lives here.
//!
//! The one exception to that ciphertext is a member coming back to a group
//! after a log-out took their state, see
//! [`MlsClient::rejoin_group`](client::MlsClient::rejoin_group). The Commit
//! they rejoin with travels in the clear, as MLS has every Commit from outside
//! a group do, and so does the GroupInfo they rejoin from, which another
//! member exports for them and the server hands on, nobody else being there
//! to. The server sees the group's public tree in them, its members' user
//! UUIDs and public keys, and nothing it could read the group with.
//!
//! # Cipher suite
//!
//! Exactly one cipher suite is built: [`CIPHER_SUITE`], `CipherSuite(65100)`,
//! mls-rs's experimental hybrid of ML-KEM-768 and DHKEM(X25519), which does
//! not interoperate with X-Wing. Confidentiality survives a break of *either*
//! primitive, which is what protects today's traffic against a
//! harvest-now-decrypt-later adversary. lidory-crypto-core's crypto provider
//! builds no other suite, and a Welcome, or a GroupInfo, naming another is
//! refused before anything is opened under it, so a peer cannot steer a group
//! onto a classical one.
//!
//! # Single active client per user
//!
//! A user has one long-term MLS signature key, recovered from their vault. Two
//! devices running with the same identity and the same stored state would fork
//! the group, so exactly one active client per user is assumed (the same
//! assumption the vault design already makes).

pub mod client;
mod commit_policy;
pub mod config;
pub mod group;
pub mod group_expense;
pub mod group_id;
pub mod group_information;
pub mod identity;
pub mod invitation;
pub mod key_package;
pub mod one_time_expense;
pub mod storage;
pub mod types;

use lidory_crypto_core::mls::{MlsProfile, storage::group_state::GroupStateLimits};
#[cfg(doc)]
use lidory_crypto_core::signatures::suite::CIPHER_SUITE;

use crate::cryptography::mls::{
    config::{
        KEY_PACKAGE_LIFETIME, KEY_PACKAGE_RETENTION_AFTER_EXPIRY, LAST_RESORT_GRACE,
        MAX_MESSAGE_LEN,
    },
    group_id::DUCKCOUNT_GROUP_IDS,
    identity::fingerprint::FINGERPRINT_DOMAIN,
    key_package::generate_key_packages::MAX_ONE_TIME_KEY_PACKAGES_PER_PUBLICATION,
    storage::group_state::{
        COMMIT_ROOM_PER_MEMBER, MAX_GROUP_STATE_LEN, MAX_GROUP_STATE_LEN_PER_MEMBER,
    },
};

/// The most members a group may hold, its creator included.
///
/// Every member stores the whole ratchet tree, and the Welcome adding anybody
/// carries it, so both grow with the group: a group of a hundred is created
/// and joined in some 300 KB of state, to which a pending Commit adds up to
/// some 830 KB, both within the most a group of a hundred may store (see
/// [`GroupStateLimits::max_len_at_rest`] and [`GroupStateLimits::max_len`]
/// under [`DUCKCOUNT_MLS`]). Its one Welcome is some 280 KB, which the
/// DuckCount API is handed in Base64, some 370 KB, within the cap it holds a
/// Welcome to, see `tests/wire_sizes.rs`. The API refuses a larger group too,
/// and the two change together; a Welcome for one is refused on joining,
/// whoever wrote it.
pub const MAX_GROUP_MEMBERS: usize = 100;

/// Exposes [`MAX_GROUP_MEMBERS`] to the foreign bindings so clients can show the
/// limit and keep a selection within it instead of hardcoding it.
///
/// UniFFI has no `usize` support, so the value is narrowed to `u16`.
#[uniffi::export]
pub fn max_group_members() -> u16 {
    MAX_GROUP_MEMBERS as u16
}

/// How DuckCount's MLS clients run: its group ids and fingerprints, at most
/// [`MAX_GROUP_MEMBERS`] members a group, the longest message the DuckCount
/// API relays to one, and the key packages it takes.
pub const DUCKCOUNT_MLS: MlsProfile = MlsProfile {
    group_ids: DUCKCOUNT_GROUP_IDS,
    fingerprint_domain: FINGERPRINT_DOMAIN,
    group_state_limits: GroupStateLimits {
        max_members: MAX_GROUP_MEMBERS,
        base_len: MAX_GROUP_STATE_LEN,
        len_per_member: MAX_GROUP_STATE_LEN_PER_MEMBER,
        commit_room_per_member: COMMIT_ROOM_PER_MEMBER,
    },
    max_message_len: MAX_MESSAGE_LEN,
    key_package_lifetime: KEY_PACKAGE_LIFETIME,
    key_package_retention_after_expiry: KEY_PACKAGE_RETENTION_AFTER_EXPIRY,
    last_resort_grace: LAST_RESORT_GRACE,
    max_one_time_key_packages_per_publication: MAX_ONE_TIME_KEY_PACKAGES_PER_PUBLICATION,
};
