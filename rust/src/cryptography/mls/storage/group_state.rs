//! What a group of DuckCount's may store, the
//! [`GroupStateLimits`] of [`DUCKCOUNT_MLS`](crate::cryptography::mls::DUCKCOUNT_MLS).

#[cfg(doc)]
use lidory_crypto_core::mls::storage::group_state::GroupStateLimits;

/// The most a group of two may store as it builds a Commit, in bytes before
/// sealing: its state, and the record of each epoch it retains. Anything else
/// it stores is held to less, see [`GroupStateLimits::max_len_at_rest`].
///
/// A group's state grows with the message keys mls-rs keeps for the
/// generations a sender skipped, so that a message overtaken by a later one
/// can still be read. One message can skip up to 1024 of them, some 35 KB,
/// and a key nobody ever uses is never dropped: unbounded, a peer could grow a
/// group without end, and every operation on it would load, unseal and store
/// all of it again. A group shared with one peer starts near 12 KB, which
/// leaves it room at rest for some fourteen thousand skipped keys: that many
/// sends that never arrived, or some fourteen messages from a peer skipping as
/// many as allowed.
///
/// Past that, a message that skips anything is refused, and as a refused
/// message moves nothing forward, so is every later one from the same sender:
/// the group is of no more use for reading them.
///
/// A larger group may store more, see [`GroupStateLimits::max_len`].
pub(crate) const MAX_GROUP_STATE_LEN: usize = 512 * 1024;

/// How much more than [`MAX_GROUP_STATE_LEN`] a group may store for each member
/// past two, see [`GroupStateLimits::max_len`].
///
/// A group's state grows with its members too: each member keeps the whole
/// ratchet tree, some 3 KB a member in a group only its creator has
/// committed to yet, and 4 KB once every member has committed, as every
/// member of a group the DuckCount API holds does with the update the host
/// sends from time to time, see
/// [`MlsGroup::update`](crate::cryptography::mls::group::MlsGroup::update),
/// and a Commit pending takes some 8 KB a member more, see
/// [`COMMIT_ROOM_PER_MEMBER`]. Twelve KiB a member leaves a group whose every
/// member has committed some 375 KB of room for skipped keys at rest at a
/// hundred, and one only its creator has committed to as much as a group of
/// two has, some 480 KB, up to a hundred.
pub(crate) const MAX_GROUP_STATE_LEN_PER_MEMBER: usize = 12 * 1024;

/// How much of what a group may store is kept for the Commit it builds, for
/// each member and one more, see [`GroupStateLimits::max_len_at_rest`].
///
/// A group holding a pending Commit stores the group the Commit makes beside
/// the one it is: some 8.2 KB a member where every member has committed once,
/// and up to 10 KB a member in the smallest groups. Nine KiB for each member
/// and one more holds the largest Commit this library builds, an update, with
/// 6 KB to spare at any size, and a removal with more. An addition takes less
/// for each member it adds than [`MAX_GROUP_STATE_LEN_PER_MEMBER`], which a
/// Commit adding them may store more.
pub(crate) const COMMIT_ROOM_PER_MEMBER: usize = 9 * 1024;
