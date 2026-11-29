//! The errors of this library's MLS clients, and of the signatures they make.

use std::fmt::Display;

use mls_rs_core::error::IntoAnyError;

use crate::cryptography::mls::MAX_GROUP_MEMBERS;
#[cfg(doc)]
use crate::cryptography::mls::{client, group, group_id};

/// MLS related errors.
#[derive(Debug, Clone, uniffi::Error)]
pub enum MlsError {
    /// The host's storage callback failed.
    StorageFailed(String),
    /// A stored record could not be authenticated: it was truncated, tampered
    /// with, sealed under a different secret, or moved to another slot.
    StorageIntegrityFailed,
    /// The sealing key could not be derived from the provided secret.
    KeyDerivationFailed,
    /// The underlying MLS implementation rejected the operation.
    ProtocolFailed(String),
    /// A member presented a signature key differing from the one pinned for
    /// their user UUID on first contact. Carries the offending user UUID.
    ///
    /// This is either a legitimate key rotation or an impersonation attempt.
    /// The library cannot tell them apart, so it fails closed and leaves the
    /// decision to the user; see
    /// [`clear_identity_pin`](client::MlsClient::clear_identity_pin).
    IdentityKeyMismatch(String),
    /// A credential was not a basic credential holding a valid user UUID.
    InvalidCredential,
    /// A key package could not be parsed, or was not a key package at all.
    InvalidKeyPackage,
    /// The key packages fetched for some invitees are none they can be added
    /// with: unparsable, not key packages, of another cipher suite, expired,
    /// or asserting a user other than the one they were fetched for. Carries
    /// the user UUID of every such invitee, in the order they were given.
    UnusableKeyPackages(Vec<String>),
    /// The Welcome a commit produced carries no secret for one of the invitees
    /// it was built for. Carries that invitee's user UUID.
    UnmatchedWelcome(String),
    /// No group with the given MLS group id is stored locally.
    GroupNotFound,
    /// A Welcome is for a group this device holds, or for one it deleted at
    /// the epoch the Welcome is for or a later one, until pruning forgets the
    /// deletion. Joining it would put that group back at an epoch this device
    /// held already.
    GroupAlreadyJoined,
    /// A Welcome, or a GroupInfo a rejoin is built from, is for a group whose
    /// id is not the one derived for the group the host expects it to be, see
    /// [`group_id`]: whoever wrote it gave it the id of another group, or one
    /// no client of this library derives.
    UnexpectedGroupId,
    /// A group, one a Welcome or a GroupInfo is for or one already joined,
    /// holds members other than exactly this user and the ones the host
    /// expected, or does not hold, besides this user, the one member the host
    /// named, or a Commit adding members would add somebody another member
    /// proposed too. A GroupInfo a rejoin is built from is refused this way
    /// too when it does not hold this user's own leaf, under the signature
    /// key this device holds.
    UnexpectedMembers,
    /// A GroupInfo was signed by nobody this device trusts: neither by this
    /// user's own signature key nor by the key pinned for the member it names
    /// as its signer, or its signature does not hold, see
    /// [`MlsClient::rejoin_group`](client::MlsClient::rejoin_group). Another
    /// member's may be.
    UntrustedGroupInfo,
    /// A group would hold more than [`MAX_GROUP_MEMBERS`] members: one being
    /// created or added to, refused before anything is built, or one a
    /// Welcome or a GroupInfo a rejoin is built from is for, refused before
    /// anything is stored or pinned.
    TooManyMembers,
    /// No member of the group holds the given user UUID.
    MemberNotFound(String),
    /// An MLS message could not be decoded, or describes a group no client of
    /// this library produces, or is not the kind of message the operation
    /// takes: a GroupInfo a rejoin is built from is refused this way when it
    /// is not a GroupInfo, does not carry the ratchet tree and the key an
    /// external commit is built with, or is for an epoch other than the one
    /// the host expected.
    InvalidMessage,
    /// A message would change a group in a way the host does not allow: a
    /// Commit the commit policy the host holds the group to does not allow,
    /// refused before anything it carries is checked, or before the leaf its
    /// update path gives a committer other than the creator is checked against
    /// any pin, or a Proposal, which no member may send where a policy is
    /// held, or a Commit from outside the group other than a member's resync
    /// of their own leaf, see
    /// [`process_incoming_message`](group::MlsGroup::process_incoming_message).
    /// Nothing was stored, and the group is as it was.
    UnauthorizedChange,
    /// Storing a group would grow its state, or the record of an epoch it
    /// retains, past the most a group of its members may store, see
    /// `max_group_state_len_at_rest` in `storage/group_state.rs`. Nothing was
    /// stored. A message refused this way leaves the group as it was; after
    /// any other operation, the group in memory may still hold the refused
    /// change, and has to be loaded again.
    ///
    /// At rest, a message refused stays refused, and so does every later one
    /// its sender sent in that epoch, see `MAX_GROUP_STATE_LEN`. While a
    /// Commit of this user's is pending, though, the refusal can be for the
    /// room the Commit takes, as a large one leaves no room to read or send
    /// anything beside it: the message is then read, or sent, once the Commit
    /// is applied or discarded, and has to be kept until then.
    GroupStateTooLarge,
    /// A lock guarding MLS state was poisoned by a panic in another thread.
    LockPoisoned,
}

impl Display for MlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MlsError::StorageFailed(error) => write!(f, "MLS storage failed: {}", error),
            MlsError::StorageIntegrityFailed => {
                write!(f, "A stored MLS record failed authentication.")
            }
            MlsError::KeyDerivationFailed => write!(f, "MLS key derivation failed."),
            MlsError::ProtocolFailed(error) => write!(f, "MLS protocol error: {}", error),
            MlsError::IdentityKeyMismatch(user_uuid) => write!(
                f,
                "The signature key of user {} does not match the pinned one.",
                user_uuid
            ),
            MlsError::InvalidCredential => write!(f, "Invalid MLS credential."),
            MlsError::InvalidKeyPackage => write!(f, "Invalid MLS key package."),
            MlsError::UnusableKeyPackages(user_uuids) => write!(
                f,
                "The key packages of users {} cannot be used.",
                user_uuids.join(", ")
            ),
            MlsError::UnmatchedWelcome(user_uuid) => {
                write!(
                    f,
                    "The Welcome message carries no secret for user {}.",
                    user_uuid
                )
            }
            MlsError::GroupNotFound => write!(f, "MLS group not found."),
            MlsError::GroupAlreadyJoined => write!(f, "MLS group already joined."),
            MlsError::UnexpectedGroupId => {
                write!(
                    f,
                    "The MLS group id is not the one the group is expected to have."
                )
            }
            MlsError::UnexpectedMembers => {
                write!(f, "The MLS group does not hold the expected members.")
            }
            MlsError::UntrustedGroupInfo => {
                write!(f, "The MLS GroupInfo was not signed by a trusted member.")
            }
            MlsError::TooManyMembers => write!(
                f,
                "An MLS group cannot hold more than {} members.",
                MAX_GROUP_MEMBERS
            ),
            MlsError::MemberNotFound(user_uuid) => {
                write!(f, "User {} is not a member of this group.", user_uuid)
            }
            MlsError::InvalidMessage => write!(f, "Invalid MLS message."),
            MlsError::UnauthorizedChange => {
                write!(
                    f,
                    "The MLS message changes the group in a way that is not allowed."
                )
            }
            MlsError::GroupStateTooLarge => {
                write!(f, "The MLS group state would grow too large to store.")
            }
            MlsError::LockPoisoned => write!(f, "MLS state lock was poisoned."),
        }
    }
}

impl std::error::Error for MlsError {}

impl IntoAnyError for MlsError {
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        Ok(Box::new(self))
    }
}
