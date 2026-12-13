//! The MLS client: one user's identity, key packages, and groups.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[cfg(doc)]
use lidory_crypto_core::mls::invitation::validate_invitees;
#[cfg(doc)]
use lidory_crypto_core::mls::tree_bounds::{self, MAX_GROUP_CONTEXT_LEN, max_tree_message_len};
use lidory_crypto_core::mls::{
    client,
    identity::credential::credential_for,
    storage::MlsStore,
    types::{
        GroupCreation, GroupInfoContents, GroupJoin, GroupRejoin, InviteeKeyPackage,
        KeyPackageBundle, PinnedIdentity, VouchedMember,
    },
};
#[cfg(doc)]
use lidory_crypto_core::signatures::suite::CIPHER_SUITE;
use lidory_crypto_core::signatures::{error::MlsError, fingerprint::safety_number};

#[cfg(doc)]
use crate::cryptography::mls::config::LAST_RESORT_GRACE;
use crate::cryptography::mls::{
    DUCKCOUNT_MLS,
    group::MlsGroup,
    group_expense::{self, GroupExpenseDeletion, GroupExpenseVersion},
    group_information::{self, GroupInformation},
    invitation::{welcome_payload, welcome_payload_extensions},
    one_time_expense::{self, OneTimeExpenseManifest, OneTimeExpenseSettledMark},
    types::{PinCopyCheck, WelcomeInspection},
};
#[cfg(doc)]
use crate::cryptography::mls::{MAX_GROUP_MEMBERS, group_id};

/// One user's MLS client.
///
/// # Relationship to the DuckCount API
///
/// Every method here produces bytes for exactly one API call, or consumes bytes
/// from one, or both, as a rejoin does. The client knows nothing about HTTP or
/// message ordering (those belong to the host), and of the API's group UUIDs
/// only that the id of a group it holds is derived from one, see [`group_id`].
///
/// # Threading
///
/// The client is safe to share between threads, but MLS operations on one
/// client are serialised: they mutate stored state, and interleaving them would
/// corrupt it.
#[derive(uniffi::Object, Debug)]
pub struct MlsClient(pub(crate) client::MlsClient);

#[uniffi::export]
impl MlsClient {
    /// Opens the MLS client for a user, creating its identity on first use.
    ///
    /// The first call generates the user's long-term signature key pair and
    /// stores it sealed. Later calls reuse it. `secret` must be the same value
    /// every time, it is what the stored state is sealed with, so a different
    /// secret makes every existing group unreadable.
    ///
    /// The pins are checked as the client opens, and a store holding them as
    /// versions of lidory-crypto-core before the pin map did is migrated, one
    /// way: those versions no longer open it. Before anything else, the host
    /// then checks the copy it keeps of every pin against them, see
    /// [`check_pin_copy`](Self::check_pin_copy).
    ///
    /// # Arguments
    ///
    /// * `user_uuid` - The user's UUID, in canonical hyphenated lowercase form.
    /// * `secret` - The user's vault secret, used to derive the sealing key.
    /// * `store` - Host storage for MLS state.
    ///
    /// # Returns
    ///
    /// * `Result<Self, MlsError>` - The ready client.
    ///
    /// # Errors
    ///
    /// * `MlsError::InvalidCredential` - If `user_uuid` is not a canonical UUID.
    ///   Nothing is written.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - If stored state fails authentication,
    ///   which is what a wrong `secret` looks like, or the pin map is missing
    ///   or older than the one the identity record was written with, or a pin
    ///   stored by a version before the pin map fails to open as it is
    ///   migrated.
    /// * `MlsError::KeyDerivationFailed` - If deriving the sealing key fails.
    /// * `MlsError::ProtocolFailed` - If generating the signature key pair fails.
    #[uniffi::constructor]
    pub fn new(
        user_uuid: String,
        secret: Vec<u8>,
        store: Arc<dyn MlsStore>,
    ) -> Result<Self, MlsError> {
        Ok(Self(client::MlsClient::new(
            user_uuid,
            secret,
            store,
            &DUCKCOUNT_MLS,
        )?))
    }

    /// Opens the MLS client for a user, installing a signature key recovered
    /// from their vault.
    ///
    /// Use this on a fresh device. Restoring the original key is what lets
    /// existing peers keep recognising the user: a newly generated key would be
    /// rejected by everyone who has already pinned the old one.
    ///
    /// Any signature key already stored locally is replaced. The pins are
    /// checked and kept, as [`new`](Self::new) does, and the host checks its
    /// copy of every pin against them before anything else, see
    /// [`check_pin_copy`](Self::check_pin_copy): after a log-out, that copy is
    /// what puts them back.
    ///
    /// # Arguments
    ///
    /// * `user_uuid` - The user's UUID, in canonical hyphenated lowercase form.
    /// * `secret` - The user's vault secret, used to derive the sealing key.
    /// * `store` - Host storage for MLS state.
    /// * `signature_private_key` - The private key previously returned by
    ///   [`signature_private_key`](Self::signature_private_key).
    /// * `signature_public_key` - Its matching public key.
    ///
    /// # Returns
    ///
    /// * `Result<Self, MlsError>` - The ready client.
    ///
    /// # Errors
    ///
    /// * `MlsError::InvalidCredential` - If `user_uuid` is not a canonical UUID.
    ///   Nothing is written.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - If stored state fails
    ///   authentication, the identity record already stored included, or the
    ///   pin map is missing or older than the one that record was written
    ///   with, or a pin stored by a version before the pin map fails to open
    ///   as it is migrated.
    /// * `MlsError::KeyDerivationFailed` - If deriving the sealing key fails.
    #[uniffi::constructor]
    pub fn restore(
        user_uuid: String,
        secret: Vec<u8>,
        store: Arc<dyn MlsStore>,
        signature_private_key: Vec<u8>,
        signature_public_key: Vec<u8>,
    ) -> Result<Self, MlsError> {
        Ok(Self(client::MlsClient::restore(
            user_uuid,
            secret,
            store,
            signature_private_key,
            signature_public_key,
            &DUCKCOUNT_MLS,
        )?))
    }

    /// The user's MLS signature public key.
    ///
    /// This is the value to publish as the account's public key at registration,
    /// and the value peers pin. It is not secret.
    pub fn signature_public_key(&self) -> Vec<u8> {
        self.0.signature_public_key()
    }

    /// The user's MLS signature private key.
    ///
    /// # Warning
    ///
    /// This is the user's MLS identity. It is exposed for one purpose: storing
    /// it in the user's vault so a reinstall can recover it with
    /// [`restore`](Self::restore). It must never be logged, sent anywhere
    /// unencrypted, or persisted outside the vault.
    pub fn signature_private_key(&self) -> Vec<u8> {
        self.0.signature_private_key()
    }

    /// Signs one version of a one-time expense this user is the creditor of.
    ///
    /// See [`one_time_expense`] for what the signature covers, and
    /// [`verify_one_time_expense`](one_time_expense::verify_one_time_expense)
    /// for checking it.
    ///
    /// # Errors
    ///
    /// * `MlsError::ProtocolFailed` - If the manifest cannot be encoded or signed.
    pub fn sign_one_time_expense(
        &self,
        manifest: OneTimeExpenseManifest,
    ) -> Result<Vec<u8>, MlsError> {
        one_time_expense::sign(&self.0, manifest)
    }

    /// Signs the mark saying whether a one-time expense this user is the
    /// creditor of has been paid back.
    ///
    /// See [`OneTimeExpenseSettledMark`] for what it covers, and
    /// [`verify_one_time_expense_settled_mark`](one_time_expense::verify_one_time_expense_settled_mark)
    /// for checking it.
    ///
    /// # Errors
    ///
    /// * `MlsError::ProtocolFailed` - If the mark cannot be encoded or signed.
    pub fn sign_one_time_expense_settled_mark(
        &self,
        mark: OneTimeExpenseSettledMark,
    ) -> Result<Vec<u8>, MlsError> {
        one_time_expense::sign_settled_mark(&self.0, mark)
    }

    /// Signs one version of the information of a group this user owns.
    ///
    /// See [`group_information`] for what the signature covers, and
    /// [`verify_group_information`](group_information::verify_group_information)
    /// for checking it.
    ///
    /// # Errors
    ///
    /// * `MlsError::ProtocolFailed` - If the information cannot be encoded or
    ///   signed.
    pub fn sign_group_information(
        &self,
        information: GroupInformation,
    ) -> Result<Vec<u8>, MlsError> {
        group_information::sign(&self.0, information)
    }

    /// Signs one version of a group expense this user writes, be it the
    /// expense's creation or an edit. A settlement's verifies only when this
    /// user is the member it was paid to and the version is its creation, a
    /// settlement being never edited.
    ///
    /// See [`group_expense`] for what the signature covers, and
    /// [`verify_group_expense`](group_expense::verify_group_expense) for
    /// checking it.
    ///
    /// # Errors
    ///
    /// * `MlsError::ProtocolFailed` - If the version cannot be encoded or
    ///   signed.
    pub fn sign_group_expense(&self, version: GroupExpenseVersion) -> Result<Vec<u8>, MlsError> {
        group_expense::sign(&self.0, version)
    }

    /// Signs the flag saying whether a group expense is deleted, as this user
    /// deletes or restores it. A settlement's verifies only when this user is
    /// the member it was paid to and the flag deletes it.
    ///
    /// See [`GroupExpenseDeletion`] for what it covers, and
    /// [`verify_group_expense_deletion`](group_expense::verify_group_expense_deletion)
    /// for checking it.
    ///
    /// # Errors
    ///
    /// * `MlsError::ProtocolFailed` - If the flag cannot be encoded or signed.
    pub fn sign_group_expense_deletion(
        &self,
        deletion: GroupExpenseDeletion,
    ) -> Result<Vec<u8>, MlsError> {
        group_expense::sign_deletion(&self.0, deletion)
    }

    /// Generates key packages to publish so peers can add this user to groups
    /// while they are offline, and retires every last-resort key package
    /// generated before.
    ///
    /// See
    /// [`generate_key_packages`](lidory_crypto_core::mls::key_package::generate_key_packages::generate_key_packages)
    /// for what the bundle contains and how often to republish.
    ///
    /// A retired key package still opens a Welcome for [`LAST_RESORT_GRACE`]
    /// from this call, then the first
    /// [`prune_key_packages`](Self::prune_key_packages) deletes its secrets.
    /// The grace runs from this call, not from the publication, while the
    /// server keeps handing out the last-resort key package it holds until the
    /// bundle replaces it. So the host publishes the whole bundle right away,
    /// its last-resort key package replacing the server's even when only
    /// one-time ones were wanted, and generates another soon if the
    /// publication fails: every day before one is published comes off the
    /// time a Welcome sealed to the server's has to arrive.
    ///
    /// Every last-resort key package the store holds is retired, whoever's it
    /// is: each user has a store of their own.
    ///
    /// # Arguments
    ///
    /// * `one_time_count` - How many one-time key packages to generate.
    ///
    /// # Returns
    ///
    /// * `Result<KeyPackageBundle, MlsError>` - The key packages to publish.
    ///
    /// # Errors
    ///
    /// On any error, publish nothing and call it again: what it generated
    /// before failing stays stored, unpublished, and the next call retires
    /// it.
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If generating the key packages, or
    ///   reading back the last-resort one, fails.
    /// * `MlsError::InvalidKeyPackage` - If the last-resort extension cannot be
    ///   encoded, the last-resort key package generated holds no reference, or
    ///   a retired record cannot be encoded again.
    /// * `MlsError::StorageFailed` - If the generated secrets cannot be stored,
    ///   or the older last-resort ones retired.
    /// * `MlsError::StorageIntegrityFailed` - If a record cannot be sealed, or
    ///   a stored record opens but holds no key package.
    pub fn generate_key_packages(&self, one_time_count: u32) -> Result<KeyPackageBundle, MlsError> {
        self.0.generate_key_packages(one_time_count)
    }

    /// Deletes the secrets of the key packages that expired long enough ago
    /// that no Welcome can still need them, and returns how many went.
    ///
    /// The records of the deleted groups go too, never before every key
    /// package held when they were deleted is pruned: once the latest
    /// expiration those had at the deletion is past the retention, well after
    /// any of them retired since has gone. No Welcome this device was joined
    /// from can be opened again by then, so none can put such a group back at
    /// an epoch this device held, see [`delete_group`](Self::delete_group). A
    /// Welcome adding this device back to one of them, for a later epoch, is
    /// joined before as after.
    ///
    /// A last-resort key package goes as well at the first call once
    /// [`LAST_RESORT_GRACE`] has passed since a newer one was generated, see
    /// [`generate_key_packages`](Self::generate_key_packages).
    ///
    /// Call it at startup and daily, as well as after publishing, which is
    /// when they pile up, each time only once nothing waiting for the user on
    /// the server is left unread: called after publishing alone, it reaches a
    /// retired last-resort key package only at the publication after its
    /// grace. See
    /// [`KEY_PACKAGE_RETENTION_AFTER_EXPIRY`](crate::cryptography::mls::config::KEY_PACKAGE_RETENTION_AFTER_EXPIRY)
    /// for how long an expired key package is kept, and why.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::StorageFailed` - If the host storage fails. The records
    ///   deleted before it did stay deleted.
    pub fn prune_key_packages(&self) -> Result<u32, MlsError> {
        self.0.prune_key_packages()
    }

    /// Creates a group containing this user and the given invitees.
    ///
    /// The group is created and the invitees added in one step, so the returned
    /// state is final: there is no Commit to distribute, because nobody else was
    /// in the group to receive one. That matches `POST /groups`, which takes
    /// only the one Welcome every invitee joins from.
    ///
    /// The group exists locally as soon as this returns. If the server rejects
    /// the request, call [`delete_group`](Self::delete_group) to discard it.
    /// Each invitee's signature key is pinned to them either way, once the
    /// group is stored, and those nothing was pinned for before are named in
    /// [`GroupCreation::newly_pinned_user_uuids`], which the host adds to its
    /// copy of every pin, see [`pinned_signature_key`](Self::pinned_signature_key).
    ///
    /// `welcome_payload` is how the host hands the invitees what they need
    /// beside the group itself, such as the keys to its members' profiles. It
    /// travels inside the Welcome, encrypted to them and signed by this user,
    /// and each reads it back from [`WelcomeInspection::welcome_payload`].
    /// This library does not look inside. The key the group's own fields are
    /// sealed under is not for it to carry: every member derives it from the
    /// epoch they are in, see
    /// [`MlsGroup::content_key`](crate::cryptography::mls::group::MlsGroup::content_key).
    ///
    /// The group's id is derived from `group_uuid`, see [`group_id`], which
    /// the invitees join it as.
    ///
    /// # Arguments
    ///
    /// * `group_uuid` - The UUID the DuckCount API is to hold the group under,
    ///   as [`new_group_id`](crate::cryptography::group_uuid::new_group_id)
    ///   minted it for this user, or `None` for a group it holds none for: a
    ///   direct channel or a contact request.
    /// * `invitees` - The user UUID and fetched key package of each invitee.
    /// * `welcome_payload` - What to hand the invitees, if anything. The
    ///   Welcome carrying it is held to [`max_tree_message_len`] of
    ///   [`MAX_GROUP_MEMBERS`], as every invitee holds it.
    ///
    /// # Returns
    ///
    /// * `Result<GroupCreation, MlsError>` - The new group's id, the Welcome,
    ///   and the invitees pinned just now.
    ///
    /// # Errors
    ///
    /// * `MlsError::TooManyMembers` - If the group would hold more than
    ///   [`MAX_GROUP_MEMBERS`] members, this user included. Nothing is done.
    /// * `MlsError::GroupStateTooLarge` - If the group would grow past the most a
    ///   group may store.
    /// * `MlsError::UnusableKeyPackages` - Naming every invitee whose key
    ///   package cannot be used, see [`validate_invitees`], one past the bounds
    ///   of [`tree_bounds`] included. Nothing is done.
    /// * `MlsError::IdentityKeyMismatch` - If an invitee's signature key differs
    ///   from the one pinned for them.
    /// * `MlsError::UnmatchedWelcome` - If an invitee has no secret in the Welcome.
    /// * `MlsError::UnauthorizedChange` - If the group's tree or group context
    ///   would be past the bounds every member holds them to, see
    ///   [`tree_bounds`], which key packages within theirs never take it past.
    ///   Nothing is done.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If `invitees` is empty, or the Welcome
    ///   would be longer than [`max_tree_message_len`] allows, which no invitee
    ///   joins from (nothing is done in either), or the group or commit cannot
    ///   be built.
    /// * `MlsError::StorageFailed` - If the new group cannot be stored, which
    ///   pins nobody, or writing the invitees' pins fails once it is, which
    ///   leaves the group stored under an id the host is not told.
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, the map was rolled back,
    ///   or the identity record holds another key than this client's, see
    ///   [`pin_identity`](Self::pin_identity).
    pub fn create_group(
        &self,
        group_uuid: Option<String>,
        invitees: Vec<InviteeKeyPackage>,
        welcome_payload: Option<Vec<u8>>,
    ) -> Result<GroupCreation, MlsError> {
        self.0.create_group_with_extensions(
            group_uuid,
            invitees,
            welcome_payload_extensions(welcome_payload),
        )
    }

    /// Reads what a Welcome says without joining the group it is for.
    ///
    /// It runs every check [`join_group`](Self::join_group) runs before it
    /// stores the group but the one against the members the host expects,
    /// which is what this tells it instead: who wrote the Welcome, who else is
    /// in the group, what was handed with it, the id the group is joined
    /// under, and whether the Welcome is sealed to this user's last-resort key
    /// package. It stores nothing, pins nobody and spends no key package, so
    /// the Welcome joins afterwards all the same. Once it has, this refuses
    /// it.
    ///
    /// It exists for a host that decides whether to trust a Welcome from what
    /// the Welcome itself says, its committer and its payload. That decision
    /// has to come before [`join_group`](Self::join_group) stores the group,
    /// since a Welcome once joined can never be joined again, even if its
    /// group is deleted at once: one joined only to be found wanting, or left
    /// for later, would leave its group unjoinable on this device until a
    /// later Welcome added this user to it again. Once the host trusts it, it
    /// joins with [`WelcomeInspection::member_uuids`] as the expected members,
    /// and keeps the inspection until the join returns, for a join it may have
    /// to recover, see [`join_group`](Self::join_group).
    ///
    /// The group's id is checked against the one derived for
    /// `expected_group_uuid`, as on a join, so no Welcome to another group is
    /// read as one to the group the host expects. What it cannot tell is the
    /// Welcome the DuckCount API stored with a group it holds from one a
    /// member posted there later, for a group of their own under the same
    /// UUID, see [`group_id`]: the host inspects only the one it would join
    /// from, as [`join_group`](Self::join_group) says.
    ///
    /// The members' keys are checked against those already pinned for them,
    /// as on a join, so a Welcome whose committer the host has pinned was
    /// signed with the pinned key.
    ///
    /// # Arguments
    ///
    /// * `welcome` - The Welcome ciphertext, as on
    ///   [`join_group`](Self::join_group).
    /// * `expected_group_uuid` - The UUID of the group the host expects it to
    ///   be for, as on [`join_group`](Self::join_group).
    ///
    /// # Returns
    ///
    /// * `Result<WelcomeInspection, MlsError>` - Who wrote the Welcome, the
    ///   other members, what was handed with it, the group's id, and whether
    ///   it is sealed to a last-resort key package.
    ///
    /// # Errors
    ///
    /// * `MlsError::TooManyMembers` - As on [`join_group`](Self::join_group).
    /// * `MlsError::InvalidMessage` - As on [`join_group`](Self::join_group).
    /// * `MlsError::UnexpectedGroupId` - As on [`join_group`](Self::join_group).
    /// * `MlsError::IdentityKeyMismatch` - If a member's signature key differs
    ///   from the one pinned for them.
    /// * `MlsError::InvalidCredential` - If a member's credential is malformed.
    /// * `MlsError::GroupAlreadyJoined` - As on [`join_group`](Self::join_group).
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If the Welcome is not addressed to this
    ///   user, or its one-time key package has already been used.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, or the map was rolled
    ///   back.
    pub fn inspect_welcome(
        &self,
        welcome: Vec<u8>,
        expected_group_uuid: Option<String>,
    ) -> Result<WelcomeInspection, MlsError> {
        let group_ids = DUCKCOUNT_MLS.group_ids;

        let contents = self
            .0
            .inspect_welcome_contents(welcome, expected_group_uuid.clone())?;

        // The id the Welcome was checked against, derived again: the group's
        // own, which nothing hands back.
        let mls_group_id = match expected_group_uuid {
            Some(group_uuid) => group_ids.server_group_id(&group_uuid),
            None => group_ids.nonce_group_id(
                &contents
                    .group_info_extensions
                    .get(group_ids.nonce_extension)
                    .ok_or(MlsError::UnexpectedGroupId)?
                    .extension_data,
            ),
        };

        Ok(WelcomeInspection {
            committer_user_uuid: contents.committer_user_uuid,
            member_uuids: contents.member_uuids,
            welcome_payload: welcome_payload(&contents.group_info_extensions),
            mls_group_id,
            from_last_resort: contents.from_last_resort,
        })
    }

    /// Joins a group from a Welcome message.
    ///
    /// A Welcome is its author's word for who is in the group, so it is only
    /// accepted when the group holds exactly this user and `expected_members`,
    /// the users the host knows the Welcome to be about (for a contact
    /// request, its sender as the server authenticated them).
    ///
    /// A host that cannot know them any better than the Welcome does takes
    /// them from it, with [`inspect_welcome`](Self::inspect_welcome), once it
    /// trusts its committer. A server's list of a group's members is one it
    /// cannot go by: it is today's, while the Welcome's tree is of the epoch
    /// it opens, and a member who has left since, with nobody committing their
    /// removal yet, is still in the tree but gone from the list.
    ///
    /// The members are checked against the keys already pinned for them, and
    /// only pinned when `pin_members` says the host already trusts them, once
    /// the group is stored. A Welcome read to find out who sent it, and then
    /// refused, must not decide who anybody is: the host pins those with
    /// [`MlsGroup::pin_members`] once it trusts them, or, in a group the
    /// DuckCount API holds, any one of them with [`MlsGroup::pin_member`], on
    /// the word of its creator. Those nothing was pinned for before are named
    /// in [`GroupJoin::newly_pinned_user_uuids`], which the host adds to its
    /// copy of every pin, see [`pinned_signature_key`](Self::pinned_signature_key).
    ///
    /// Whether the Welcome was sealed to this user's last-resort key package
    /// the join returns in [`GroupJoin::from_last_resort`], as
    /// [`inspect_welcome`](Self::inspect_welcome) does before it, see
    /// [`WelcomeInspection::from_last_resort`].
    ///
    /// A Welcome for a group of more than [`MAX_GROUP_MEMBERS`] members is
    /// refused as well, whoever wrote it, before anything is stored or pinned.
    /// So is one whose tree is past the bounds every member holds a tree to,
    /// see [`tree_bounds`], before its tree is decoded whole and anybody in it
    /// is checked against a pin.
    ///
    /// So is one for any group but the one the host expects, before anything
    /// looks the group up: its id has to be the one derived for
    /// `expected_group_uuid`, see [`group_id`]. A channel or a contact request,
    /// which a host joins from anybody, can then never take the id of a group
    /// the DuckCount API holds, and no Welcome is joined as one to a group it
    /// is not for.
    ///
    /// The id of a group the API holds is anybody's to derive who knows its
    /// UUID, though, as every one of its members does, and any of them can
    /// create a group of their own under it and post its Welcome to the
    /// others, which the API lets any member do. Once this device joined
    /// theirs, the refusal below would keep it out of the real one for good.
    /// So a host joins a group the API holds only from the Welcome the API
    /// stored with it, or with the addition of this user to it, which comes
    /// first among the messages waiting for this user there, and never from
    /// one posted later.
    ///
    /// A Welcome for a group this device holds is refused, and so is one for a
    /// group it deleted, unless it is for an epoch past the one the group was
    /// at when deleted. A last-resort key package survives the joins it
    /// serves, so the same Welcome can be replayed, and joining it again would
    /// put the group back at the epoch the Welcome was for: any Welcome this
    /// device was joined from is for that epoch or an earlier one. A deleted
    /// group is forgotten once that key package is pruned, see
    /// [`prune_key_packages`](Self::prune_key_packages): no such Welcome opens
    /// by then. With the id derived, and the Welcome to a group the API holds
    /// the one it stored, a Welcome refused this way is one to the group this
    /// device joined before, never a channel's or a contact request's that took
    /// its id.
    ///
    /// One for a later epoch is let through, and is not necessarily the
    /// group's own: the creator adding this user back to a group they were
    /// removed from writes one, but so can anybody who knows the group's UUID,
    /// as every member does, for a group of their own under the same id,
    /// putting it at whichever epoch they like, see [`group_id`]. A host joining a group it
    /// left back does so only from the Welcome the API stored with this user's
    /// addition, as above, and only once
    /// [`inspect_welcome`](Self::inspect_welcome) names as its committer the
    /// creator it recorded for the group.
    ///
    /// # Arguments
    ///
    /// * `welcome` - The Welcome ciphertext: for a group the API holds, the one
    ///   it stored with the group, see above.
    /// * `expected_group_uuid` - The UUID the DuckCount API holds the group
    ///   under, in canonical hyphenated lowercase form, or `None` for a group
    ///   it holds none for: a direct channel or a contact request.
    /// * `expected_members` - The UUIDs of every member other than this user.
    /// * `pin_members` - Whether to pin them now.
    ///
    /// # Returns
    ///
    /// * `Result<GroupJoin, MlsError>` - The MLS group id of the joined group,
    ///   the members pinned just now, and whether the Welcome was sealed to a
    ///   last-resort key package.
    ///
    /// # Errors
    ///
    /// * `MlsError::TooManyMembers` - If the group holds more than
    ///   [`MAX_GROUP_MEMBERS`] members, or its tree spreads over more nodes
    ///   than a group of that many does.
    /// * `MlsError::GroupStateTooLarge` - If the group would grow past the most a
    ///   group may store.
    /// * `MlsError::InvalidMessage` - If the Welcome is longer than
    ///   [`max_tree_message_len`] allows for [`MAX_GROUP_MEMBERS`] members,
    ///   cannot be parsed, names another cipher suite than [`CIPHER_SUITE`]
    ///   or carries a GroupInfo that does, carries a tree past its bounds or a
    ///   group context past [`MAX_GROUP_CONTEXT_LEN`], see [`tree_bounds`], or
    ///   puts the group at an epoch past 2^32 - 1, which no real group
    ///   reaches.
    /// * `MlsError::UnexpectedGroupId` - If the group's id is not the one
    ///   derived for `expected_group_uuid`.
    /// * `MlsError::IdentityKeyMismatch` - If a member's signature key differs
    ///   from the one pinned for them.
    /// * `MlsError::InvalidCredential` - If a member's credential is malformed.
    /// * `MlsError::UnexpectedMembers` - If the group's members are not exactly
    ///   this user and `expected_members`.
    /// * `MlsError::GroupAlreadyJoined` - If this device holds the group, or
    ///   deleted it at the Welcome's epoch or a later one and has not
    ///   forgotten it yet.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If the Welcome is not addressed to this
    ///   user, or its one-time key package has already been used.
    /// * `MlsError::StorageFailed` - If the joined group cannot be stored,
    ///   which pins nobody, or writing the pins fails once it is. The group is
    ///   then joined and its Welcome spent: a retry fails with
    ///   `ProtocolFailed` for a Welcome sealed to a one-time key package, and
    ///   with `GroupAlreadyJoined` for one sealed to a last-resort key
    ///   package. The host loads the group under
    ///   [`WelcomeInspection::mls_group_id`], from the inspection it makes
    ///   before every join it may have to recover, and pins its members with
    ///   [`MlsGroup::pin_members`].
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, the map was rolled back,
    ///   or the identity record holds another key than this client's, see
    ///   [`pin_identity`](Self::pin_identity).
    pub fn join_group(
        &self,
        welcome: Vec<u8>,
        expected_group_uuid: Option<String>,
        expected_members: Vec<String>,
        pin_members: bool,
    ) -> Result<GroupJoin, MlsError> {
        self.0
            .join_group(welcome, expected_group_uuid, expected_members, pin_members)
    }

    /// Rejoins a group the DuckCount API holds from outside it, with the
    /// GroupInfo `group_info` another member exported, see
    /// [`MlsGroup::rejoin_group_info`], for a member whose device holds none
    /// of the group's state: one a log-out emptied.
    ///
    /// A log-out takes every group's state with it, and a member who signs
    /// back in is still a member of each: the server lists them, the others
    /// keep encrypting to the leaf they had, but this device holds none of the
    /// secrets to read what they write. RFC 9420's resync brings it back: an
    /// external commit removing the leaf this user had and seating a new one,
    /// naming the same user under the same signature key, which
    /// [`restore`](Self::restore) put back from the vault. Nothing else
    /// changes, and every member takes it, from any member, see
    /// [`MlsGroup::process_incoming_message`]: the group holds the same
    /// members once it is applied, and the same keys but for the ones this
    /// device decrypts with. The Commit is for
    /// `POST /groups/{uuid}/commits/rejoin`, which stores it as the one Commit
    /// of the epoch the server lists the group in.
    ///
    /// The GroupInfo travels through the server unsealed, so before anything
    /// is built, it has to be one this device can take the word of, and for
    /// the group the host expects:
    ///
    /// * its signer, the member it names as having signed it, has to hold, in
    ///   the tree it carries, the key pinned for them, or be this user under
    ///   this user's own signature key, as a GroupInfo this user's device
    ///   exported before it was logged out is, and the signature has to hold:
    ///   anything else is the server's word for the group, and is refused as
    ///   [`MlsError::UntrustedGroupInfo`];
    /// * its group id has to be the one derived for `expected_group_uuid`, see
    ///   [`group_id`], and its epoch `expected_epoch`, the one the server
    ///   lists the group in, and stores the next Commit for;
    /// * its epoch can be no earlier than `min_epoch`, nor than the floor the
    ///   record of the group's deletion holds until pruning forgets it, see
    ///   [`delete_group`](Self::delete_group): the epoch this device deleted it
    ///   at, or, where a rejoin deleted the state an earlier one left, the one
    ///   before. Where this device holds state of the group, the floor is the
    ///   epoch before that state's, or the record's where that is later;
    /// * neither its signer nor anybody its tree holds may be among
    ///   `removed_members`;
    /// * its tree has to hold this user and exactly `expected_members`, at
    ///   most [`MAX_GROUP_MEMBERS`] in all, and hold this user under the
    ///   signature key this device holds: the leaf the Commit removes.
    ///
    /// A signer this device trusts vouches for who signed, not for when, nor
    /// for what. A member removed keeps the key pinned for them and the state
    /// they held, and the server can list the group in any epoch, with the
    /// members it had then. The floor refuses a GroupInfo of an epoch that
    /// ended, replayed, whoever signed it, and `removed_members` one a removed
    /// member signed for an epoch of their own making. And any user pinned on
    /// this device or vouched for can make up a group of their own under the
    /// group's UUID, holding this user from a key package of theirs, and sign
    /// its GroupInfo. Members past the epoch refuse the Commit, but the server
    /// picks who receives it, and whoever made the GroupInfo takes it and
    /// reads what this device sends. A removal made while this device was
    /// logged out, or after it deleted the group, is caught by neither the
    /// floor nor `removed_members`, only by confirmation.
    ///
    /// Until the group is confirmed, the host takes it for one somebody else
    /// may read: it hands it none of the group's older content keys, whatever
    /// [`GroupRejoin::is_signer_pinned`] says, and seals nothing new under the
    /// key of the epoch it is in. In a group the DuckCount API holds, any
    /// member may remove the departed or update their own leaf, see
    /// [`CommitPolicy`], so a Commit one of them made may never have reached
    /// the creator, and the server can then hold the creator in this device's
    /// fork: what they send confirms nothing alone. The group is confirmed
    /// only once this device has read a Commit or an application message from
    /// every member the group holds, each pinned before the rejoin, as after a
    /// log-out the copy of every pin the host put back pins them, see
    /// [`check_pin_copy`](Self::check_pin_copy): a departed member holds it
    /// back until somebody removes them. Whoever made a removal or an update
    /// is past the epoch it ended, and refuses this device's Commit unless it
    /// is for the epoch they are in. Even that falls short where another
    /// member, logged out across that Commit too, rejoined the same fork. A
    /// resync confirms nothing, a Commit leaving the members as they were
    /// counting as one, an update included, nor does a pin taken from the
    /// rejoined group, as [`MlsGroup::pin_member`] takes one: it is its
    /// signer's word.
    ///
    /// Every leaf of the tree is then checked against the key pinned for whom
    /// it names, as on a join. Nobody is pinned, as on a join that pins
    /// nobody, see [`join_group`](Self::join_group): the members are who the
    /// signer, a member this device trusts, says they are, and the host pins
    /// any of them from the group as it would in a group it joined, with
    /// [`MlsGroup::pin_member`].
    ///
    /// mls-rs builds a Commit from outside a group applied: the group this
    /// stores is in the epoch the Commit makes, `expected_epoch + 1`, and holds
    /// no Commit pending, unlike after every other Commit, see
    /// [`MlsGroup::has_pending_commit`]. Nor does it hold anything of the epoch
    /// before, which this device never held: the content key of the epoch the
    /// GroupInfo is for is not this device's to derive, only that of the epoch
    /// the Commit makes, see [`MlsGroup::content_key`]. If the server refuses
    /// the Commit, its epoch taken by another, the host deletes the group, see
    /// [`delete_group`](Self::delete_group), and rejoins it from a GroupInfo
    /// of the epoch the server is in. A GroupInfo is for one Commit: members
    /// refuse a second built from it, its epoch gone once the first is
    /// applied. If the server refuses the Commit for any other reason, or the
    /// host does not know whether it took it, the host rejoins again, from a
    /// GroupInfo of the epoch the server lists, without deleting the group: it
    /// would hold the next rejoin to the epoch a Commit the server never took
    /// makes. For the same reason, the host raises `min_epoch` to
    /// [`GroupRejoin::epoch`] only once the server took the Commit.
    ///
    /// Whatever this device holds of the group already is deleted first: the
    /// state an earlier rejoin stored, whose Commit the host never sent or
    /// never recorded, and the records of epochs a write cut short left
    /// behind. Either would be an orphan of an earlier attempt, and either
    /// would keep mls-rs from storing the group it builds. It is deleted as
    /// [`delete_group`](Self::delete_group) deletes it, once the GroupInfo has
    /// passed every check above, and before mls-rs checks the tree against
    /// it: a GroupInfo refused then leaves the device with neither. State held
    /// is taken for an earlier rejoin's, at the epoch that rejoin's Commit
    /// makes, which the server may never have taken, so a GroupInfo of the
    /// epoch before it is taken too. A host holding the group live, rather
    /// than state an earlier rejoin left, calls
    /// [`delete_group`](Self::delete_group) before it rejoins: over the state
    /// it holds, a rejoin takes a GroupInfo one epoch older than that state.
    ///
    /// [`MlsGroup::rejoin_group_info`]: crate::cryptography::mls::group::MlsGroup::rejoin_group_info
    /// [`MlsGroup::process_incoming_message`]: crate::cryptography::mls::group::MlsGroup::process_incoming_message
    /// [`MlsGroup::pin_member`]: crate::cryptography::mls::group::MlsGroup::pin_member
    /// [`MlsGroup::members`]: crate::cryptography::mls::group::MlsGroup::members
    /// [`MlsGroup::has_pending_commit`]: crate::cryptography::mls::group::MlsGroup::has_pending_commit
    /// [`MlsGroup::content_key`]: crate::cryptography::mls::group::MlsGroup::content_key
    /// [`CommitPolicy`]: crate::cryptography::mls::types::CommitPolicy
    ///
    /// # Arguments
    ///
    /// * `group_info` - The GroupInfo a member exported, as the server served
    ///   it.
    /// * `expected_group_uuid` - The UUID the DuckCount API holds the group
    ///   under.
    /// * `expected_epoch` - The epoch the server lists the group in.
    /// * `min_epoch` - The last epoch the host saw the server take for the
    ///   group, the one the last Commit it processed or applied, the join, or
    ///   the rejoin the server took, put the group in, 0 for none. Never
    ///   lowered, not even for a GroupInfo refused under it, and kept, with
    ///   `removed_members` and the creator's roster, where a log-out does not
    ///   clear it and the server cannot serve an older copy: sealed and
    ///   versioned, in the device's keychain or keystore, or in a backup the
    ///   server cannot roll back. The vault, which the server holds, is no
    ///   such backup unless its versions are checked against something the
    ///   server cannot roll back: a copy the server rolls back to before a
    ///   removal lets through a GroupInfo that removal ended, which only
    ///   confirmation then catches.
    /// * `expected_members` - The UUIDs of every member of the group other
    ///   than this user, as its tree holds them: the members the server
    ///   lists, and the departed ones whose removal nobody has committed yet.
    ///   For the creator's own rejoin, the roster their host recorded
    ///   instead, which goes stale across a log-out in which another member
    ///   removed somebody departed: their rejoin then fails with
    ///   `MlsError::UnexpectedMembers` from every GroupInfo until their host
    ///   learns of the removal from something other than the server's list.
    /// * `removed_members` - The UUIDs of every member the host saw removed
    ///   from the group and has not seen added back since, kept with
    ///   `min_epoch`. A member's removal shows as a Commit after which they are
    ///   no longer among [`MlsGroup::members`], and their addition as one after
    ///   which they are among them again: a Commit the host processed or
    ///   applied in the group, never the server's list or a GroupInfo it
    ///   serves, or the Commit adding them back that this device refused with
    ///   a key-change alert, once the user has verified the key it seats them
    ///   under, see [`clear_identity_pin`](Self::clear_identity_pin). A
    ///   member added back while this device was logged out stays among them,
    ///   and the rejoin fails until the host learns of it so: with
    ///   `MlsError::UntrustedGroupInfo` from a GroupInfo they signed,
    ///   `MlsError::UnexpectedMembers` from any other.
    /// * `vouched_members` - The members the host recorded for this group
    ///   while it held it, each under the signature key its tree held for
    ///   them: whom a GroupInfo is taken from besides those pinned, and, for
    ///   whoever signed it, what every other leaf is held to. Of this group
    ///   alone: a member can read their own group anyway, and being held to
    ///   this, can add nothing to it by vouching for it but the members added
    ///   since the host last recorded them.
    ///
    /// Every UUID in canonical hyphenated lowercase form.
    ///
    /// # Returns
    ///
    /// * `Result<GroupRejoin, MlsError>` - The group's id, the Commit, and the
    ///   epoch it takes the group to.
    ///
    /// # Errors
    ///
    /// * `MlsError::InvalidMessage` - If `group_info` is longer than
    ///   [`max_tree_message_len`] allows for [`MAX_GROUP_MEMBERS`] members,
    ///   cannot be parsed, is not a GroupInfo, is of another cipher suite than
    ///   [`CIPHER_SUITE`], carries no ratchet tree or no key to build an
    ///   external commit with, as one [`MlsGroup::rejoin_group_info`] exports
    ///   always does, carries a tree past its bounds, see [`tree_bounds`], or
    ///   a group context past [`MAX_GROUP_CONTEXT_LEN`], or is for an epoch
    ///   other than `expected_epoch`, or below the floor above, or past
    ///   2^32 - 1, which no real group reaches. Nothing is deleted.
    /// * `MlsError::UnexpectedGroupId` - If the group's id is not the one
    ///   derived for `expected_group_uuid`. Nothing is deleted.
    /// * `MlsError::TooManyMembers` - If the tree holds more than
    ///   [`MAX_GROUP_MEMBERS`] members, or spreads over more nodes than a
    ///   group of that many does. Nothing is deleted.
    /// * `MlsError::UntrustedGroupInfo` - If the GroupInfo's signer is among
    ///   `removed_members`, or is neither this user under their own signature
    ///   key, nor a member under the key pinned for them, nor one no key is
    ///   pinned for under the key `vouched_members` holds for them, or its
    ///   signature does not hold, or a member no key is pinned for holds
    ///   another key in its tree than the one `vouched_members` holds for
    ///   them. Nothing is deleted, and another member's GroupInfo may be
    ///   taken.
    /// * `MlsError::UnexpectedMembers` - If the tree holds anybody among
    ///   `removed_members`, or its members are not this user and exactly
    ///   `expected_members`, or hold this user under another signature key
    ///   than this device's. Nothing is deleted.
    /// * `MlsError::IdentityKeyMismatch` - If a member's signature key differs
    ///   from the one pinned for them.
    /// * `MlsError::InvalidCredential` - If a UUID in `expected_members`,
    ///   `removed_members` or `vouched_members` is not in canonical form,
    ///   nothing being deleted then, or a member's credential is malformed.
    /// * `MlsError::GroupStateTooLarge` - If the group would grow past the most
    ///   a group may store. Nothing is stored.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If the tree does not match the
    ///   GroupInfo, or the Commit cannot be built.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, or the map was rolled
    ///   back.
    #[allow(clippy::too_many_arguments)]
    pub fn rejoin_group(
        &self,
        group_info: Vec<u8>,
        expected_group_uuid: String,
        expected_epoch: u64,
        min_epoch: u64,
        expected_members: Vec<String>,
        removed_members: Vec<String>,
        vouched_members: Vec<VouchedMember>,
    ) -> Result<GroupRejoin, MlsError> {
        self.0.rejoin_group(
            group_info,
            expected_group_uuid,
            expected_epoch,
            min_epoch,
            expected_members,
            removed_members,
            vouched_members,
        )
    }

    /// Reads what a GroupInfo says of its group without rejoining it: the
    /// group's id and epoch, who signed it and whether they are pinned, and
    /// every member its tree holds, each with the fingerprint and signature
    /// key their leaf holds.
    ///
    /// It is how the host reads the key a Commit refused with
    /// `MlsError::IdentityKeyMismatch` seats a member under, a key-change
    /// alert the tree this device holds cannot settle, see
    /// [`clear_identity_pin`](Self::clear_identity_pin). The host asks for a
    /// GroupInfo as it does for a rejoin, one another member exports, see
    /// [`MlsGroup::rejoin_group_info`], and checks that it is of the epoch
    /// that Commit makes and signed by a member of the group other than the
    /// one the alert names before it goes by the key read from it: nothing
    /// else ties the GroupInfo to that Commit.
    ///
    /// It runs every check [`rejoin_group`](Self::rejoin_group) runs on its
    /// GroupInfo before it builds anything, but those tied to what a rejoin
    /// expects: the GroupInfo may be of any epoch up to 2^32 - 1, hold
    /// anybody, this user or not, and lack the key an external commit is
    /// built with, and its signer is trusted as a rejoin trusts them but for
    /// `removed_members`, which it is not given. Its signature is checked: a
    /// GroupInfo signed by the member the alert is about, whose leaf holds
    /// another key than their pin, is refused, and the host takes one another
    /// member exported. Each member is read with the key their leaf holds,
    /// checked neither against their pin nor against `vouched_members`, which
    /// says whom the GroupInfo is taken from and no more.
    ///
    /// Its signer vouches for who signed, not for when, nor for what: the
    /// GroupInfo may be of an epoch long gone, signed by a member removed
    /// since from the state they kept, or of a group a user pinned on this
    /// device made up under the same UUID, its id derived alike. The user's
    /// check of a key read from it shows that the key is the member's, not
    /// that the group holds it: that rests on the host's checks of its epoch
    /// and signer.
    ///
    /// It stores nothing, deletes nothing and pins nobody, whether this device
    /// holds the group or not.
    ///
    /// [`MlsGroup::rejoin_group_info`]: crate::cryptography::mls::group::MlsGroup::rejoin_group_info
    ///
    /// # Arguments
    ///
    /// * `group_info` - The GroupInfo a member exported, as the server served
    ///   it.
    /// * `expected_group_uuid` - The UUID the DuckCount API holds the group
    ///   under, in canonical hyphenated lowercase form.
    /// * `vouched_members` - The members the host recorded for this group, as
    ///   on [`rejoin_group`](Self::rejoin_group).
    ///
    /// # Returns
    ///
    /// * `Result<GroupInfoContents, MlsError>` - The group's id and epoch, the
    ///   GroupInfo's signer and whether they are pinned, and every member.
    ///
    /// # Errors
    ///
    /// * `MlsError::InvalidMessage` - If `group_info` is longer than
    ///   [`max_tree_message_len`] allows for [`MAX_GROUP_MEMBERS`] members,
    ///   cannot be parsed, is not a GroupInfo, is of another cipher suite than
    ///   [`CIPHER_SUITE`], carries no ratchet tree, carries a tree past its
    ///   bounds, see [`tree_bounds`], or a group context past
    ///   [`MAX_GROUP_CONTEXT_LEN`], or is for an epoch past 2^32 - 1, which no
    ///   real group reaches.
    /// * `MlsError::UnexpectedGroupId` - If the group's id is not the one
    ///   derived for `expected_group_uuid`.
    /// * `MlsError::TooManyMembers` - If the tree holds more than
    ///   [`MAX_GROUP_MEMBERS`] members, or spreads over more nodes than a
    ///   group of that many does.
    /// * `MlsError::UntrustedGroupInfo` - If the GroupInfo's signer is neither
    ///   this user under their own signature key, nor a member under the key
    ///   pinned for them, nor one no key is pinned for under the key
    ///   `vouched_members` holds for them, or its signature does not hold.
    ///   Another member's GroupInfo may be taken.
    /// * `MlsError::InvalidCredential` - If a UUID in `vouched_members` is not
    ///   in canonical form, or a member's credential is malformed.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If mls-rs cannot check the GroupInfo's
    ///   signature otherwise.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, or the map was rolled
    ///   back.
    pub fn inspect_group_info(
        &self,
        group_info: Vec<u8>,
        expected_group_uuid: String,
        vouched_members: Vec<VouchedMember>,
    ) -> Result<GroupInfoContents, MlsError> {
        self.0
            .inspect_group_info(group_info, expected_group_uuid, vouched_members)
    }

    /// Opens a group this user already belongs to.
    ///
    /// # Arguments
    ///
    /// * `mls_group_id` - The group id returned by [`create_group`](Self::create_group)
    ///   or [`join_group`](Self::join_group).
    ///
    /// # Returns
    ///
    /// * `Result<Arc<MlsGroup>, MlsError>` - The group.
    ///
    /// # Errors
    ///
    /// * `MlsError::GroupNotFound` - If no such group is stored.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::StorageIntegrityFailed` - If the stored state fails authentication.
    pub fn load_group(&self, mls_group_id: Vec<u8>) -> Result<Arc<MlsGroup>, MlsError> {
        Ok(Arc::new(MlsGroup(self.0.load_group(mls_group_id)?)))
    }

    /// Deletes a group's stored state and every retained prior epoch.
    ///
    /// Call this once the user has left a group, been removed from one, or when
    /// a group creation was rejected by the server. Nothing else removes group
    /// secrets: MLS keeps them even after the local member is removed.
    ///
    /// A last-resort key package the group was joined from stays: with a copy
    /// of this device's store and of the secret it is sealed under, and the
    /// Welcomes and Commits the server relayed, it rebuilds the group from the
    /// join to this user's own first Commit in it until it is pruned, see
    /// [`generate_key_packages`](Self::generate_key_packages).
    ///
    /// The epoch the group is at is kept, or the later one the record of an
    /// earlier deletion holds, so that every Welcome it was joined from stays
    /// refused, while a later one adding this user back to it can be joined,
    /// see [`join_group`](Self::join_group). A group whose stored
    /// state no longer opens is deleted too, every Welcome to it refused until
    /// [`prune_key_packages`](Self::prune_key_packages) forgets it. A group
    /// this device does not hold, deleted already or never joined, is left as
    /// it is.
    ///
    /// # Arguments
    ///
    /// * `mls_group_id` - The group to forget.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    pub fn delete_group(&self, mls_group_id: Vec<u8>) -> Result<(), MlsError> {
        self.0.delete_group(mls_group_id)
    }

    /// The safety number of this user and another, if a key is pinned for them.
    ///
    /// Both users' devices show the same sixty digits, see [`safety_number`],
    /// as long as each holds the other's real key. Read to each other in person
    /// or over a call the two trust, matching digits mean nobody stands between
    /// them.
    ///
    /// Only the key pinned for the peer counts, never one a key package or
    /// anything else the server serves carries: the pin is what every message
    /// from them is checked against, so it is what the users have to verify.
    ///
    /// # Arguments
    ///
    /// * `peer_user_uuid` - The other user's UUID, in canonical hyphenated
    ///   lowercase form.
    ///
    /// # Returns
    ///
    /// * `Result<Option<String>, MlsError>` - The safety number, or `None` when
    ///   no key is pinned for them.
    ///
    /// # Errors
    ///
    /// * `MlsError::InvalidCredential` - If `peer_user_uuid` is not a canonical
    ///   UUID.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, or the map was rolled
    ///   back.
    pub fn safety_number(&self, peer_user_uuid: String) -> Result<Option<String>, MlsError> {
        self.0.safety_number(peer_user_uuid)
    }

    /// The safety number of this user and another under `peer_signature_key`,
    /// whatever key is pinned for them.
    ///
    /// For a key-change alert, see
    /// [`clear_identity_pin`](Self::clear_identity_pin): `peer_signature_key`
    /// is the key the group holds for the peer, read as that says, and the
    /// digits match those the peer's device shows, see
    /// [`safety_number`](Self::safety_number), only if that key is theirs.
    /// Anywhere else, the safety number to show is the one
    /// [`safety_number`](Self::safety_number) makes from the pin.
    ///
    /// # Arguments
    ///
    /// * `peer_user_uuid` - The other user's UUID, in canonical hyphenated
    ///   lowercase form.
    /// * `peer_signature_key` - The signature public key to render for them.
    ///
    /// # Returns
    ///
    /// * `Result<String, MlsError>` - The safety number.
    ///
    /// # Errors
    ///
    /// * `MlsError::InvalidCredential` - If `peer_user_uuid` is not a canonical
    ///   UUID.
    pub fn safety_number_for_key(
        &self,
        peer_user_uuid: String,
        peer_signature_key: Vec<u8>,
    ) -> Result<String, MlsError> {
        // Only for the core's check of a canonical UUID.
        credential_for(&peer_user_uuid)?;

        Ok(safety_number(
            DUCKCOUNT_MLS.fingerprint_domain,
            &self.0.user_uuid(),
            &self.0.signature_public_key(),
            &peer_user_uuid,
            &peer_signature_key,
        ))
    }

    /// The signature key pinned for another user, if they have been seen.
    ///
    /// Pins live in the host's store, which on a device is the app's database,
    /// and a log-out empties it. The signature key pair itself survives,
    /// backed up in the vault and restored through [`MlsClient::restore`], but
    /// the pins do not, and a client that has forgotten them trusts the next
    /// key package the server serves for each peer. The store can also be
    /// rolled back as a whole, to an older copy of it, or lose its identity
    /// record with its pins, which nothing in it reveals.
    ///
    /// So the host keeps a copy of every pin outside the store, where a backup
    /// of the device does not restore it, and with the key pair's backup in
    /// the vault too, so that it follows the user through a log-out and to a
    /// new device, though whoever holds that backup can roll it back:
    ///
    /// - It adds to it the key of every user a call names as pinned just now,
    ///   read with this: the `newly_pinned_user_uuids` of
    ///   [`create_group`](Self::create_group), [`join_group`](Self::join_group)
    ///   and [`MlsGroup::add_members`], what [`MlsGroup::pin_members`] and
    ///   [`pin_identities`](Self::pin_identities) return, and the
    ///   `uncopied_pins` of [`check_pin_copy`](Self::check_pin_copy). One whose
    ///   key its copy already holds lost their pin, and the host warns the
    ///   user, see
    ///   [`GroupJoin::newly_pinned_user_uuids`](lidory_crypto_core::mls::types::GroupJoin::newly_pinned_user_uuids).
    /// - It adds the key of the user it pinned with [`MlsGroup::pin_member`]
    ///   or [`pin_identity`](Self::pin_identity). It removes the one it cleared
    ///   with [`clear_identity_pin`](Self::clear_identity_pin), and keeps that
    ///   key aside, as cleared for that user, until that same key is pinned for
    ///   them again.
    /// - Each time the process that changes pins opens the client, see
    ///   [`pin_identity`](Self::pin_identity), before anything is sent,
    ///   processed or pruned, it passes its copy and the keys it keeps aside to
    ///   [`check_pin_copy`](Self::check_pin_copy), which puts back what the
    ///   store lacks.
    ///
    /// [`MlsGroup::add_members`]: crate::cryptography::mls::group::MlsGroup::add_members
    /// [`MlsGroup::pin_members`]: crate::cryptography::mls::group::MlsGroup::pin_members
    /// [`MlsGroup::pin_member`]: crate::cryptography::mls::group::MlsGroup::pin_member
    ///
    /// # Arguments
    ///
    /// * `user_uuid` - The user's UUID, in canonical hyphenated lowercase form.
    ///
    /// # Errors
    ///
    /// * `MlsError::InvalidCredential` - If `user_uuid` is not a canonical UUID.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, or the map was rolled
    ///   back.
    pub fn pinned_signature_key(&self, user_uuid: String) -> Result<Option<Vec<u8>>, MlsError> {
        self.0.pinned_signature_key(user_uuid)
    }

    /// Every signature key pinned, by user UUID in order.
    ///
    /// What the host compares the copy it keeps of every pin with, see
    /// [`check_pin_copy`](Self::check_pin_copy), which does it as the client
    /// opens.
    ///
    /// # Errors
    ///
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, or the map was rolled
    ///   back.
    pub fn pinned_identities(&self) -> Result<Vec<PinnedIdentity>, MlsError> {
        self.0.pinned_identities()
    }

    /// Pins `signature_key` to `user_uuid`, unless a different one is already
    /// pinned.
    ///
    /// For putting back one pin the host kept; for every pin it kept, see
    /// [`check_pin_copy`](Self::check_pin_copy). It refuses rather than
    /// overwrites: a restored pin disagreeing with one this client already
    /// holds is the same event pinning exists to report, and the fact that
    /// one of the two came from a backup makes it no less worth reporting.
    ///
    /// It is also how the host pins a member's key again after a key-change
    /// alert, the key the user verified, once the pin it replaces is cleared,
    /// see [`clear_identity_pin`](Self::clear_identity_pin).
    ///
    /// Pins change under a lock one process holds: a host opening the client
    /// in a second process, an app extension say, does so only once the first
    /// open has returned, and makes every restore, and every call that can pin
    /// or clear a pin, from one process only, putting back its copy of every
    /// pin included. Two processes changing pins at once can drop each
    /// other's pins without any error.
    ///
    /// # Arguments
    ///
    /// * `user_uuid` - The user's UUID, in canonical hyphenated lowercase form.
    /// * `signature_key` - The signature public key to pin to them.
    ///
    /// # Errors
    ///
    /// * `MlsError::InvalidCredential` - If `user_uuid` is not a canonical UUID.
    /// * `MlsError::IdentityKeyMismatch` - If a different key is already pinned.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, the map was rolled back,
    ///   or the identity record holds another key than this client's, as once
    ///   another client on the same store [`restore`](Self::restore)d another.
    pub fn pin_identity(&self, user_uuid: String, signature_key: Vec<u8>) -> Result<(), MlsError> {
        self.0.pin_identity(user_uuid, signature_key)
    }

    /// Pins each key to its user, as [`pin_identity`](Self::pin_identity)
    /// does, in one write: all of them or, if one has another key pinned,
    /// none. Nothing is written when every one of them is pinned already.
    ///
    /// # Returns
    ///
    /// * `Result<Vec<String>, MlsError>` - The UUIDs nothing was pinned for
    ///   until now, in the order given: pins the store had lost.
    ///
    /// # Errors
    ///
    /// * `MlsError::InvalidCredential` - If a UUID is not a canonical UUID.
    ///   Nobody is pinned.
    /// * `MlsError::IdentityKeyMismatch` - If a different key is already
    ///   pinned for one of them, whom it names. Nobody is pinned.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - As for
    ///   [`pin_identity`](Self::pin_identity).
    pub fn pin_identities(&self, identities: Vec<PinnedIdentity>) -> Result<Vec<String>, MlsError> {
        self.0.pin_identities(identities)
    }

    /// Checks the copy the host keeps of every pin against the pins the store
    /// holds, and puts back what the store lacks, see
    /// [`pinned_signature_key`](Self::pinned_signature_key).
    ///
    /// The process that changes pins calls it each time it opens the client,
    /// before anything is sent, processed or pruned; a second process opens
    /// the client only once that open has returned, and calls none of this,
    /// see [`pin_identity`](Self::pin_identity). A host keeping no copy yet,
    /// as at the first
    /// open after the upgrade to the pin map, passes an empty one: every pin
    /// then comes back in [`PinCopyCheck::uncopied_pins`], which it takes as
    /// its copy.
    ///
    /// The copy goes back in one write, all of it or nothing, see
    /// [`pin_identities`](Self::pin_identities), once every user the store
    /// holds another key for than the copy does is settled:
    ///
    /// - If the store's key for them is one the host keeps aside as cleared
    ///   for them, a store rolled back brought back a pin the host cleared:
    ///   that pin is cleared again, and the key the copy holds pinned instead.
    ///   They are named in [`PinCopyCheck::cleared_again_user_uuids`].
    /// - Otherwise their pin is left as it is, and they are named in
    ///   [`PinCopyCheck::mismatched_user_uuids`]: the host warns the user
    ///   about that contact, as about a changed key.
    ///
    /// The rest of the copy then goes back, the users the store had lost
    /// named in [`PinCopyCheck::restored_user_uuids`]. Last, every pin the
    /// copy lacks is looked at: one holding a key the host keeps aside as
    /// cleared for its user is cleared again, and any other is named in
    /// [`PinCopyCheck::uncopied_pins`], for the host to add to its copy.
    ///
    /// Calling it again after an error is safe: what it did before stays
    /// done, and the rest is done then, though the second call names only
    /// what it did itself.
    ///
    /// # Arguments
    ///
    /// * `copy` - The copy the host keeps of every pin, one key a user: the
    ///   same key twice for a user counts once.
    /// * `cleared` - The keys the host cleared with
    ///   [`clear_identity_pin`](Self::clear_identity_pin) and keeps aside, each
    ///   with the user it was cleared for, until that same key is pinned for
    ///   them again.
    ///
    /// # Returns
    ///
    /// * `Result<PinCopyCheck, MlsError>` - Who was put back, who holds
    ///   another key, whose cleared pin came back, and the pins the copy
    ///   lacks.
    ///
    /// # Errors
    ///
    /// * `MlsError::InvalidCredential` - If a UUID in `copy` or `cleared` is
    ///   not a canonical UUID, or `copy` holds two keys for one user. Nothing
    ///   is changed.
    /// * `MlsError::IdentityKeyMismatch` - If another key is pinned for a user
    ///   while it settles them, which only another call changing pins at the
    ///   same time does: the host makes none, see above.
    /// * `MlsError::StorageFailed` - If the host storage fails. Clearing a pin
    ///   again and pinning the key the copy holds are two writes: failing
    ///   between them leaves that user with no pin, so the host calls this
    ///   again before anything else.
    /// * `MlsError::StorageIntegrityFailed` - As for
    ///   [`pin_identity`](Self::pin_identity).
    pub fn check_pin_copy(
        &self,
        copy: Vec<PinnedIdentity>,
        cleared: Vec<PinnedIdentity>,
    ) -> Result<PinCopyCheck, MlsError> {
        // Checked before anything is written: a UUID in `cleared` not in
        // canonical form would match no pin, and the pin it stands for would
        // be taken for one the host never cleared.
        for kept in &cleared {
            self.0.pinned_signature_key(kept.user_uuid.clone())?;
        }

        // One key a user, or a user named twice under two keys would be
        // taken for one the store holds another key for, and left unpinned.
        let mut copied = BTreeMap::new();

        for identity in copy {
            match copied.entry(identity.user_uuid) {
                Entry::Vacant(entry) => {
                    entry.insert(identity.signature_key);
                }
                Entry::Occupied(entry) if *entry.get() == identity.signature_key => {}
                Entry::Occupied(_) => return Err(MlsError::InvalidCredential),
            }
        }

        let is_cleared = |user_uuid: &str, signature_key: &[u8]| {
            cleared.iter().any(|kept| {
                kept.user_uuid == user_uuid && kept.signature_key.as_slice() == signature_key
            })
        };

        let mut mismatched = BTreeSet::new();
        let mut cleared_again = BTreeSet::new();

        // Each round either succeeds or settles the user it names, who is
        // then cleared again or left out, once each: it ends.
        let restored_user_uuids = loop {
            let left_in = copied
                .iter()
                .filter(|(user_uuid, _)| !mismatched.contains(*user_uuid))
                .map(|(user_uuid, signature_key)| PinnedIdentity {
                    user_uuid: user_uuid.clone(),
                    signature_key: signature_key.clone(),
                })
                .collect();

            let user_uuid = match self.0.pin_identities(left_in) {
                Ok(restored) => break restored,
                Err(MlsError::IdentityKeyMismatch(user_uuid)) => user_uuid,
                Err(error) => return Err(error),
            };

            let copied_key = copied
                .get(&user_uuid)
                .ok_or_else(|| MlsError::IdentityKeyMismatch(user_uuid.clone()))?;

            match self.0.pinned_signature_key(user_uuid.clone())? {
                Some(stored)
                    if is_cleared(&user_uuid, &stored) && !cleared_again.contains(&user_uuid) =>
                {
                    self.0.clear_identity_pin(user_uuid.clone())?;
                    self.0.pin_identity(user_uuid.clone(), copied_key.clone())?;
                    cleared_again.insert(user_uuid);
                }
                // A second mismatch for a user cleared again, which only
                // another call changing pins meanwhile makes, ends here too.
                _ => {
                    mismatched.insert(user_uuid);
                }
            }
        };

        let mut uncopied_pins = Vec::new();

        for pinned in self.0.pinned_identities()? {
            if copied.contains_key(&pinned.user_uuid) {
                continue;
            }

            if is_cleared(&pinned.user_uuid, &pinned.signature_key) {
                self.0.clear_identity_pin(pinned.user_uuid.clone())?;
                cleared_again.insert(pinned.user_uuid);
            } else {
                uncopied_pins.push(pinned);
            }
        }

        Ok(PinCopyCheck {
            restored_user_uuids,
            mismatched_user_uuids: mismatched.into_iter().collect(),
            cleared_again_user_uuids: cleared_again.into_iter().collect(),
            uncopied_pins,
        })
    }

    /// Forgets the signature key pinned for a user, so the next one they are
    /// invited or trusted with is pinned afresh.
    ///
    /// # Warning
    ///
    /// This is the escape hatch for `IdentityKeyMismatch`, and it discards the
    /// only evidence that something changed. Call it only once the user has
    /// confirmed with the peer, out of band, that their key really changed,
    /// never automatically in response to the error, which would reduce
    /// pinning to no protection at all. The key pinned next is theirs to verify
    /// again, with [`safety_number`](Self::safety_number).
    ///
    /// A store rolled back as a whole, to an older copy of it, brings back the
    /// pin this cleared, and nothing in the store tells. The host removes the
    /// pin from the copy it keeps of every pin and keeps the key it cleared
    /// aside, to clear it again should a rollback bring it back, until that
    /// same key is pinned for that user again, see
    /// [`check_pin_copy`](Self::check_pin_copy).
    ///
    /// Pins change under a lock one process holds, see
    /// [`pin_identity`](Self::pin_identity).
    ///
    /// # Key-change alerts
    ///
    /// A Commit refused with `MlsError::IdentityKeyMismatch`, see
    /// [`MlsGroup::process_incoming_message`] and
    /// [`MlsGroup::process_channel_message`], is a key-change alert naming a
    /// member whose key in the group is not the one pinned for them: either
    /// their key changed, or somebody passed a key of their own off as
    /// theirs. The Commit stored nothing, and the group stays in the epoch
    /// before it, which members without that pin may have moved past, until
    /// the user settles it with that member, out of band.
    ///
    /// A member's signature key never changes in a group, every member
    /// refusing a leaf that gives its holder another key, so the Commit is one
    /// of two. Either its committer, held to their leaf, holds another key
    /// than the one this device pinned for them, which this device's tree
    /// holds too, or it seats the member under another key than the one
    /// pinned, which only that Commit holds. A Commit giving its committer
    /// another key, which lidory-crypto-core never builds, is taken by no
    /// member, so no tree or GroupInfo holds that key: there is no new key
    /// to read for them.
    ///
    /// 1. The host records with the alert the key pinned for them when the
    ///    Commit was refused, and reads the key the group holds for them.
    ///    Where [`MlsGroup::members`] holds them under another key than that
    ///    one, the key read is the one it holds. Otherwise the host asks for
    ///    a GroupInfo as for a rejoin, and reads it with
    ///    [`inspect_group_info`](Self::inspect_group_info), checking that it
    ///    is of the epoch the Commit makes, its `epoch` one past
    ///    [`MlsGroup::epoch`], and signed by a member other than the one the
    ///    alert names, its `signer_user_uuid` among [`MlsGroup::members`],
    ///    before it takes the key it holds for them. That ties the key to the
    ///    Commit: the server can serve only GroupInfos members signed, and no
    ///    member signs one of another branch of the group in that epoch
    ///    unless a member committed one. A GroupInfo of another epoch, or
    ///    another signer, may hold another key for them than the Commit does,
    ///    and is passed over. None so checked can be had once the group moved
    ///    past that epoch, whose GroupInfos the server then drops, or where
    ///    nobody took the Commit, as nobody takes one giving its committer
    ///    another key. A key read that is the one pinned when the Commit was
    ///    refused leaves nothing to verify, and the pin stays, as in 4. One
    ///    pinned for them now instead, the user having verified it since,
    ///    through another group or channel they share with that member, or a
    ///    confirm here having stopped once it pinned it, needs no digits: the
    ///    host deletes the group and rejoins it, or keeps a channel, as in 3.
    ///    Any other key read is the key to verify. Where no key can be read,
    ///    there is nothing to verify, and the pin stays, as in 4, unless
    ///    another key is pinned for them now than then. The host then rejoins
    ///    as in 3 where it deleted the group already, a channel being made
    ///    again instead, and otherwise reads the refused Commit again, which
    ///    is taken where it holds them under the key pinned now and raises a
    ///    fresh alert, recording that key, where it does not: no key having
    ///    been read, only that read tells which, and a rejoin, the group
    ///    deleted first, would fail from every GroupInfo of a group seating
    ///    them under yet another key.
    /// 2. The user compares
    ///    [`safety_number_for_key`](Self::safety_number_for_key) for that key
    ///    with the safety number the member's device shows, see
    ///    [`safety_number`](Self::safety_number).
    /// 3. If the digits match, the key is theirs. The host clears their pin
    ///    with this, pins that key with [`pin_identity`](Self::pin_identity),
    ///    its copy of every pin following both, see
    ///    [`pinned_signature_key`](Self::pinned_signature_key), then deletes
    ///    the group, see [`delete_group`](Self::delete_group), and rejoins it,
    ///    see [`rejoin_group`](Self::rejoin_group), its `min_epoch` raised to
    ///    the epoch the Commit makes, in that order: the rejoin holds every
    ///    leaf to the pins, and is confirmed only by members pinned before
    ///    it. Where this device saw the member removed, the Commit seating
    ///    them again, the host drops them from `removed_members`, and from
    ///    the copy of it the host keeps, before it rejoins: that Commit, its
    ///    key now verified, is the one adding them back, which this device
    ///    never applied, and every GroupInfo of the group holds them, so the
    ///    rejoin would otherwise fail from each, with
    ///    `MlsError::UnexpectedMembers`, or `MlsError::UntrustedGroupInfo`
    ///    from one they signed. Nothing the removal guarded against gets
    ///    through for it: under the new pin, a GroupInfo signed under their
    ///    old key is refused with `MlsError::UntrustedGroupInfo`, and one
    ///    whose tree holds it with `MlsError::IdentityKeyMismatch`. A channel,
    ///    which cannot be rejoined, is kept instead, and the refused update
    ///    read again, which the key now pinned lets through.
    /// 4. If they do not, somebody stands between the two users. The pin
    ///    stays, and the user leaves the group. Its creator, who cannot leave
    ///    it, and whose device is still in the epoch the Commit is for,
    ///    removes that member with a Commit for that epoch, which the server
    ///    stores through `POST /groups/{uuid}/commits/replacement` in place of
    ///    the one refused and every one stored after it, and refuses for its
    ///    epoch through `DELETE /groups/{uuid}/members`. A member whose device
    ///    took the Commit replaced then deletes the group and rejoins it from
    ///    a GroupInfo of the highest epoch their device applied, their floor,
    ///    or a later one, see the [`group`](crate::cryptography::mls::group)
    ///    module documentation on concurrent commits. Where the server took
    ///    back several Commits, the creator's device then commits updates
    ///    until the group is back at the epoch the last Commit taken back
    ///    made, which the DuckCount API lists as the group's
    ///    `catch_up_epoch`. Until the group reaches their floor, a member
    ///    above the group's epoch has such a rejoin fail with
    ///    `MlsError::InvalidMessage`, and the host waits. What those
    ///    members wrote at the epochs the Commits taken back made is lost to
    ///    everybody, so the creator's device replaces the Commit as soon as
    ///    the user decides. A channel is deleted.
    ///
    /// A pin holds across every group: once it holds the new key, a group
    /// whose tree still holds the one cleared raises the same alert at that
    /// member's next Commit there. After a re-pin, the host reads again, as
    /// in 1, the refused Commit of every other alert naming that member, in
    /// groups and channels alike: each is taken where it holds the key now
    /// pinned, and raises a fresh alert where it does not.
    ///
    /// [`MlsGroup::process_incoming_message`]: crate::cryptography::mls::group::MlsGroup::process_incoming_message
    /// [`MlsGroup::process_channel_message`]: crate::cryptography::mls::group::MlsGroup::process_channel_message
    /// [`MlsGroup::members`]: crate::cryptography::mls::group::MlsGroup::members
    /// [`MlsGroup::epoch`]: crate::cryptography::mls::group::MlsGroup::epoch
    ///
    /// # Arguments
    ///
    /// * `user_uuid` - The user's UUID, in canonical hyphenated lowercase form.
    ///
    /// # Errors
    ///
    /// * `MlsError::InvalidCredential` - If `user_uuid` is not a canonical UUID.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - As for
    ///   [`pin_identity`](Self::pin_identity).
    pub fn clear_identity_pin(&self, user_uuid: String) -> Result<(), MlsError> {
        self.0.clear_identity_pin(user_uuid)
    }

    /// The UUID of the user this client belongs to.
    pub fn user_uuid(&self) -> String {
        self.0.user_uuid()
    }
}
