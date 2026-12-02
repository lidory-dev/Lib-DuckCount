//! How long DuckCount's key packages last, and how long a message to one of
//! its groups may be, see
//! [`DUCKCOUNT_MLS`](crate::cryptography::mls::DUCKCOUNT_MLS).

use std::time::Duration;

/// How long a generated key package stays valid.
///
/// A key package a peer picks up after expiry is refused, so this is the
/// longest a client may go without republishing. Ninety days is long enough
/// that an infrequently used install still works and short enough that an
/// abandoned key package stops being usable within a season.
pub(crate) const KEY_PACKAGE_LIFETIME: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// How long the secrets of a key package are kept once it has expired.
///
/// No peer builds a Welcome from an expired key package, since the commit that
/// adds the user checks its lifetime, but one built just before expiry can
/// still be on its way: a DuckCount peer keeps attaching a Welcome to what it
/// sends for up to a week, and it then waits on the server for as long as the
/// host leaves it unread. So the host prunes only once it has read everything
/// waiting for it, and this only has to cover what can still arrive after
/// that, the week a Welcome is attached and any difference between the two
/// clocks, which ninety days does many times over. Older ones are deleted by
/// [`MlsClient::prune_key_packages`](crate::cryptography::mls::client::MlsClient::prune_key_packages).
pub(crate) const KEY_PACKAGE_RETENTION_AFTER_EXPIRY: Duration =
    Duration::from_secs(90 * 24 * 60 * 60);

/// How long a last-resort key package stays joinable from once a newer one is
/// generated, see
/// [`MlsClient::generate_key_packages`](crate::cryptography::mls::client::MlsClient::generate_key_packages).
///
/// A last-resort key package outlives the joins it serves, so until its
/// secrets go, a copy of the device's store and of the secret it is sealed
/// under reads every group joined from it, from the join to this user's own
/// first Commit there, with the Welcomes and Commits the server relayed.
/// Retired as soon as a newer one is generated, it is kept only for as long
/// as a Welcome sealed to it can still be on its way: the week a DuckCount
/// peer keeps attaching a Welcome to what it sends, and a day for any
/// difference between the two clocks. The first
/// [`MlsClient::prune_key_packages`](crate::cryptography::mls::client::MlsClient::prune_key_packages)
/// past it deletes its secrets.
///
/// It runs from the generation, not the publication, so the host publishes
/// every bundle as soon as it is generated.
pub(crate) const LAST_RESORT_GRACE: Duration = Duration::from_secs(8 * 24 * 60 * 60);

/// The most bytes a Commit, Proposal or application message to a group may
/// take: one any longer is refused before anything is decoded from it, see
/// [`MlsGroup::process_incoming_message`](crate::cryptography::mls::group::MlsGroup::process_incoming_message).
///
/// It is the most the DuckCount API takes of any group message, the
/// `commit_message` of `MAX_COMMIT_LENGTH`, 640 KiB of Base64, decoded: a
/// Commit adding many members carries each one's key package. Welcomes and
/// GroupInfos are held to what a tree of
/// [`MAX_GROUP_MEMBERS`](crate::cryptography::mls::MAX_GROUP_MEMBERS) members
/// takes instead, see
/// [`max_tree_message_len`](lidory_crypto_core::mls::tree_bounds::max_tree_message_len),
/// above the most the API takes of either.
pub(crate) const MAX_MESSAGE_LEN: usize = 480 * 1024;
