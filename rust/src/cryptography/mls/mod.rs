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
//! Exactly one cipher suite is enabled: [`CIPHER_SUITE`], the X-Wing hybrid of
//! ML-KEM-768 and X25519. Confidentiality survives a break of *either*
//! primitive, which is what protects today's traffic against a
//! harvest-now-decrypt-later adversary. Enabling a single suite also means a
//! peer cannot negotiate a group down onto a classical one.
//!
//! # Single active client per user
//!
//! A user has one long-term MLS signature key, recovered from their vault. Two
//! devices running with the same identity and the same stored state would fork
//! the group, so exactly one active client per user is assumed (the same
//! assumption the vault design already makes).

pub mod client;
mod commit_policy;
pub mod commit_rule;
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

use std::time::Duration;

pub use crate::cryptography::signatures::{error::MlsError, suite::CIPHER_SUITE};

use crate::cryptography::mls::{
    config::{KEY_PACKAGE_LIFETIME, KEY_PACKAGE_RETENTION_AFTER_EXPIRY},
    group_id::{DUCKCOUNT_GROUP_IDS, GroupIdScheme},
    identity::fingerprint::FINGERPRINT_DOMAIN,
    key_package::generate_key_packages::MAX_ONE_TIME_KEY_PACKAGES_PER_PUBLICATION,
    storage::group_state::{
        COMMIT_ROOM_PER_MEMBER, GroupStateLimits, MAX_GROUP_STATE_LEN,
        MAX_GROUP_STATE_LEN_PER_MEMBER,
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

/// What a product sets of how its MLS clients run: how the ids of its groups
/// are derived and what fingerprints are hashed under, how many members a
/// group may hold and how much it may store, and how long its key packages
/// last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlsProfile {
    /// How the id of a group is derived, see [`group_id`].
    pub group_ids: GroupIdScheme,
    /// Domain separator of a fingerprint, see
    /// [`fingerprint`](crate::cryptography::signatures::fingerprint::fingerprint).
    pub fingerprint_domain: &'static [u8],
    /// The most members a group may hold, and how much a group of them may
    /// store.
    pub group_state_limits: GroupStateLimits,
    /// How long a generated key package stays valid.
    pub key_package_lifetime: Duration,
    /// How long the secrets of a key package are kept once it has expired,
    /// see [`MlsClient::prune_key_packages`](client::MlsClient::prune_key_packages).
    pub key_package_retention_after_expiry: Duration,
    /// The most one-time key packages generated for one publication, see
    /// [`generate_key_packages`](key_package::generate_key_packages::generate_key_packages).
    pub max_one_time_key_packages_per_publication: u32,
}

/// How DuckCount's MLS clients run: its group ids and fingerprints, at most
/// [`MAX_GROUP_MEMBERS`] members a group, and the key packages the DuckCount
/// API takes.
pub const DUCKCOUNT_MLS: MlsProfile = MlsProfile {
    group_ids: DUCKCOUNT_GROUP_IDS,
    fingerprint_domain: FINGERPRINT_DOMAIN,
    group_state_limits: GroupStateLimits {
        max_members: MAX_GROUP_MEMBERS,
        base_len: MAX_GROUP_STATE_LEN,
        len_per_member: MAX_GROUP_STATE_LEN_PER_MEMBER,
        commit_room_per_member: COMMIT_ROOM_PER_MEMBER,
    },
    key_package_lifetime: KEY_PACKAGE_LIFETIME,
    key_package_retention_after_expiry: KEY_PACKAGE_RETENTION_AFTER_EXPIRY,
    max_one_time_key_packages_per_publication: MAX_ONE_TIME_KEY_PACKAGES_PER_PUBLICATION,
};

impl From<mls_rs::error::MlsError> for MlsError {
    fn from(error: mls_rs::error::MlsError) -> Self {
        // Our identity provider, storage adapters and rules fail with our own
        // errors, which mls-rs wraps before they reach the caller. Unwrap them
        // so the host still sees the actionable variant, a pin mismatch, a
        // storage failure worth retrying or a change it does not allow, rather
        // than an opaque protocol failure.
        if let mls_rs::error::MlsError::IdentityProviderError(any_error)
        | mls_rs::error::MlsError::GroupStorageError(any_error)
        | mls_rs::error::MlsError::KeyPackageRepoError(any_error)
        | mls_rs::error::MlsError::MlsRulesError(any_error) = &error
            && let Some(ours) = any_error.inner_dyn_error().downcast_ref::<MlsError>()
        {
            return ours.clone();
        }

        if matches!(error, mls_rs::error::MlsError::GroupNotFound) {
            return MlsError::GroupNotFound;
        }

        MlsError::ProtocolFailed(error.to_string())
    }
}
