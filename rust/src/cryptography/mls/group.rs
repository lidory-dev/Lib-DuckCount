//! One MLS group, and the discipline for changing it.
//!
//! # Applying a commit at the right moment
//!
//! Every method that produces a Commit leaves it *pending*: the local group has
//! not moved to the new epoch yet. The host sends the bytes to the server and
//! then reports what happened:
//!
//! - accepted → [`apply_pending_commit`](MlsGroup::apply_pending_commit);
//! - rejected → [`clear_pending_commit`](MlsGroup::clear_pending_commit).
//!
//! Applying before the server accepts would strand the local client an epoch
//! ahead of everybody else, unable to read anything they send.
//!
//! Pending commits are persisted, so a crash between sending and confirming is
//! recoverable rather than fatal: on restart [`has_pending_commit`](MlsGroup::has_pending_commit)
//! is still true, and the host resolves it the same way once it knows the
//! request's fate.
//!
//! The one Commit that is not left pending is a rejoin, see
//! [`MlsClient::rejoin_group`](crate::cryptography::mls::client::MlsClient::rejoin_group):
//! mls-rs builds a Commit from outside the group already applied, and the
//! group it stores is in the epoch the Commit makes. It holds nothing of the
//! epoch before, which this device never held, so there is nothing to go back
//! to: refused, the group is deleted, and rejoined again from a GroupInfo of
//! the epoch the server is in.
//!
//! # Concurrent commits
//!
//! MLS allows exactly one Commit per epoch. Two members committing at once
//! would fork the group, so clients converge on one rule: **the first Commit in
//! server order wins.**
//!
//! The DuckCount API stores one Commit for each epoch of a group it holds, and
//! only through the routes that change the group's members: each reads the
//! epoch a Commit is for from its cleartext header, and stores it only for the
//! epoch the group is in, refusing any other with a 409 naming that epoch.
//! `POST /groups/{uuid}/messages` refuses whatever that header does not name
//! an application message. A Commit stored there would take every member who
//! applied it to an epoch the server never counted, and the server would
//! refuse whatever they wrote from then on, as written for an epoch the group
//! is not in. A Commit relabelled to get through is read as an application
//! message, the label being authenticated with it, and fails to open, see
//! [`read_application_message`](MlsGroup::read_application_message) and
//! [`process_incoming_message`](MlsGroup::process_incoming_message).
//!
//! The member whose Commit was refused clears it, see
//! [`clear_pending_commit`](MlsGroup::clear_pending_commit), and reads the one
//! stored before it. The one exception is the creator replacing another
//! member's Commit that their device refused: the server then stores the
//! creator's after it, for the same epoch, and a member who refused the first
//! applies the second.
//!
//! That order is observable and identical for everyone, since
//! `GET /groups/{uuid}/messages` returns rows by ascending id. Processing them
//! strictly in that order is therefore all a client has to do. If a Commit
//! arrives while this client has one pending, applying the incoming one clears
//! the pending commit automatically; the local change simply did not happen and
//! has to be reissued.
//!
//! In a group the DuckCount API holds, its creator commits whatever they
//! change, and any other member only the removal of members who have departed,
//! which is how a member who left is cut off while the creator's phone is
//! offline, and, from outside the group, the resync of their own leaf that
//! brings them back after a log-out, which changes nobody. Such a removal has
//! to remove exactly the members the server stored it with, who it checked had
//! departed: the host passes their list with each message, and every member
//! decides on it alike, see [`CommitPolicy`]. Every member refuses any other
//! Commit, see
//! [`process_incoming_message`](MlsGroup::process_incoming_message). A refused
//! Commit applies nothing and clears nothing, a Commit of this user's still
//! pending included. What can compete, then, is any two of these: a Commit of
//! the creator's, a member's removal of somebody who departed, and a member's
//! rejoin. The one the server stored is the one every member applies, a Commit
//! of their own still pending cleared as they apply it, and a rejoin that lost
//! is deleted and made again, see above.

use std::sync::{Mutex, MutexGuard};

use lidory_crypto_core::mls::{
    commit_rule::CommitRule,
    identity::credential::user_uuid_from,
    invitation::{pin_invitees, shared_welcome, validate_invitees},
    storage::identity_pin::IdentityPinStore,
    types::{
        AddMembersOutput, ApplicationMessage, InviteeKeyPackage, MemberInfo, ProcessedMessage,
    },
};
use lidory_crypto_core::signatures::{error::MlsError, fingerprint::fingerprint};
use mls_rs::group::proposal::Proposal;
use mls_rs::group::{
    ApplicationMessageDescription, CommitEffect, ContentType, ReceivedMessage, Sender,
};
use mls_rs::{ExtensionList, Group, MlsMessage, MlsMessageDescription, WireFormat};
use mls_rs_core::crypto::SignaturePublicKey;

#[cfg(doc)]
use crate::cryptography::mls::MAX_GROUP_MEMBERS;
use crate::cryptography::mls::{
    MlsProfile,
    config::{DuckCountMlsConfig, with_commit_rule},
    invitation::welcome_payload_extensions,
    storage::group_state::{Allowance, with_allowance},
    types::CommitPolicy,
};

/// A group this user belongs to.
///
/// # Threading
///
/// Operations on one group are serialised: they mutate stored state, and
/// interleaving them would corrupt it.
#[derive(uniffi::Object)]
pub struct MlsGroup {
    group: Mutex<Group<DuckCountMlsConfig>>,
    pins: IdentityPinStore,
    profile: &'static MlsProfile,
}

#[uniffi::export]
impl MlsGroup {
    /// The group's MLS identifier.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    pub fn mls_group_id(&self) -> Result<Vec<u8>, MlsError> {
        Ok(self.locked()?.group_id().to_vec())
    }

    /// The epoch the group is currently in.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    pub fn epoch(&self) -> Result<u64, MlsError> {
        Ok(self.locked()?.current_epoch())
    }

    /// The content key of the epoch the group is in: what the group's
    /// information and expenses are sealed under in this epoch, the key of
    /// the generation numbered as the epoch is.
    ///
    /// It is what the MLS exporter derives under the label
    /// `DuckCount 1.0 Group content key`, with the group's UUID for context,
    /// 32 bytes of it. Every member in the epoch therefore derives the same
    /// key, and nobody else can: not the server, which holds no secret of the
    /// group's, and not a member a Commit removed, who stays in the epoch it
    /// ended. Nor does any member choose it, as they would a key they handed
    /// out: it comes from the epoch's secrets, which the committer's update
    /// path goes into but does not decide.
    ///
    /// mls-rs keeps the exporter of the epoch the group is in and of no other,
    /// so the host derives the key at every epoch the group reaches, as it is
    /// created or joined and as each Commit is applied, and keeps it: the key
    /// of an epoch that has ended can no longer be derived.
    ///
    /// # Arguments
    ///
    /// * `group_uuid` - The UUID the DuckCount API holds the group under, in
    ///   canonical hyphenated lowercase form, as the API writes it.
    ///
    /// # Returns
    ///
    /// * `Result<Vec<u8>, MlsError>` - The 32-byte key.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If the key cannot be derived.
    pub fn content_key(&self, group_uuid: String) -> Result<Vec<u8>, MlsError> {
        self.export_secret(CONTENT_KEY_LABEL, group_uuid.as_bytes(), CONTENT_KEY_LEN)
    }

    /// The content key of the epoch the pending Commit leads to, see
    /// [`content_key`](Self::content_key), before the server accepts it.
    ///
    /// For a committer who sends, with the Commit, what is sealed under that
    /// epoch's key, the link back from it to the key of the epoch the group
    /// is in above all, so that the server stores them together. It is
    /// derived from a copy of the group with the Commit applied, which is
    /// dropped once the key is read: nothing is stored, and the group stays in
    /// the epoch it is in, the Commit pending until the host applies or
    /// discards it as the server decides. Once applied,
    /// [`content_key`](Self::content_key) gives the same key.
    ///
    /// # Arguments
    ///
    /// * `group_uuid` - As on [`content_key`](Self::content_key).
    ///
    /// # Returns
    ///
    /// * `Result<Vec<u8>, MlsError>` - The 32-byte key.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If no Commit is pending, or the key
    ///   cannot be derived.
    /// * `MlsError::StorageFailed` - If the host storage fails as the epochs
    ///   the group retains are looked up, which applying the Commit does.
    pub fn content_key_after_pending_commit(
        &self,
        group_uuid: String,
    ) -> Result<Vec<u8>, MlsError> {
        self.export_secret_after_pending_commit(
            CONTENT_KEY_LABEL,
            group_uuid.as_bytes(),
            CONTENT_KEY_LEN,
        )
    }

    /// The group's current members.
    ///
    /// UUIDs come from each member's credential, not from anything the server
    /// said, so this is the authoritative answer to who is in the group.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::InvalidCredential` - If a member's credential is malformed.
    pub fn members(&self) -> Result<Vec<MemberInfo>, MlsError> {
        let group = self.locked()?;

        group
            .roster()
            .members()
            .iter()
            .map(|member| {
                let user_uuid = user_uuid_from(&member.signing_identity.credential)?;
                let signature_key = member.signing_identity.signature_key.to_vec();

                Ok(MemberInfo {
                    fingerprint: fingerprint(
                        self.profile.fingerprint_domain,
                        &user_uuid,
                        &signature_key,
                    ),
                    user_uuid,
                    signature_key,
                })
            })
            .collect()
    }

    /// Pins to each of `expected_members` the signature key they hold in this
    /// group, provided it still holds exactly this user and them.
    ///
    /// This is the host saying it trusts them, for a group it joined without
    /// pinning anybody, see [`MlsClient::join_group`]: for a contact request,
    /// once the server has taken the user's acceptance. The roster is checked
    /// again because it can have changed since the join, and a member who
    /// committed others in must not get to decide who they are.
    ///
    /// [`MlsClient::join_group`]: crate::cryptography::mls::client::MlsClient::join_group
    ///
    /// # Errors
    ///
    /// * `MlsError::UnexpectedMembers` - If the members are no longer exactly
    ///   this user and `expected_members`.
    /// * `MlsError::IdentityKeyMismatch` - If a different key is pinned for one
    ///   of them by now.
    /// * `MlsError::InvalidCredential` - If a member's credential is malformed.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - If a stored pin fails authentication.
    pub fn pin_members(&self, expected_members: Vec<String>) -> Result<(), MlsError> {
        let group = self.locked()?;

        pin_peers(&self.pins, &expected_peers(&group, expected_members)?)
    }

    /// Pins to `user_uuid` the signature key they hold in this group, and
    /// nobody else.
    ///
    /// This is the host taking the group's word for one of its members, in a
    /// group the DuckCount API holds: before it sends a contact request to a
    /// member who is not a contact, so that the key package the server serves
    /// for them is checked against this key by [`MlsClient::create_group`],
    /// and refused if it carries another.
    ///
    /// The group's word is worth more than that key package, which the server
    /// serves on nobody's word but its own, because it is its creator's, and
    /// this device trusts them. The host joins such a group only from a
    /// Welcome its creator wrote, once it has pinned them, their leaf in it
    /// checked against that pin, see [`MlsClient::join_group`], so the tree it
    /// opens is the creator's word. Every member seated since was seated by a
    /// Commit of theirs: its members refuse every Proposal, and any other
    /// member's Commit but one removing members who have departed, or a
    /// member's resync of their own leaf, see
    /// [`process_incoming_message`](Self::process_incoming_message). Such a
    /// removal seats nobody, and the update path it carries is its
    /// committer's own, held to the key their leaf already had, see
    /// `check_member_committer_leaf` in `config.rs`, and a resync seats the
    /// member it removes again, under the key their leaf held, see
    /// `allows_rejoin` there, so every key in the tree is still one the
    /// creator seated. And the creator's host seats only
    /// contacts it has pinned, each checked against that pin as
    /// [`MlsClient::create_group`] or [`add_members`](Self::add_members) adds
    /// them. Both pin anybody not pinned yet from whichever key package the
    /// server served, and a member seated that way would hold a key resting on
    /// the server's word alone, which is why a host never seats one. The key a
    /// member holds in a group this device joined is the one its creator
    /// vouched for.
    ///
    /// It pins, and does not just check: the key stays pinned even if the
    /// request then fails. A pin is what every later appearance of theirs is
    /// checked against, a key package, a Welcome or Commit seating them, or
    /// their acceptance; it also makes a message of theirs read as from a
    /// pinned sender, and their safety number is made from it. Left behind,
    /// this one is harmless: it is the key their creator vouched for, and the
    /// one a request that went out would have left pinned,
    /// [`MlsClient::create_group`] pinning its invitees. They are then pinned
    /// as anybody the user sent a request to is, before they answer it, and
    /// the host goes by what they are to the user, not by the pin. A key
    /// already pinned for them is checked instead, and left as it was.
    ///
    /// [`MlsClient::join_group`]: crate::cryptography::mls::client::MlsClient::join_group
    /// [`MlsClient::create_group`]: crate::cryptography::mls::client::MlsClient::create_group
    ///
    /// # Arguments
    ///
    /// * `user_uuid` - The member's UUID, in canonical hyphenated lowercase
    ///   form.
    ///
    /// # Errors
    ///
    /// * `MlsError::UnexpectedMembers` - If no member of the group but this
    ///   user holds `user_uuid`, which is the case when it is this user's own.
    ///   Nobody is pinned.
    /// * `MlsError::IdentityKeyMismatch` - If a different key is pinned for
    ///   them already. It stays pinned.
    /// * `MlsError::InvalidCredential` - If a member's credential is malformed.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - If a stored pin fails authentication.
    pub fn pin_member(&self, user_uuid: String) -> Result<(), MlsError> {
        let group = self.locked()?;

        // The one leaf holding it, if any: mls-rs refuses a tree in which two
        // leaves share an identity.
        let (_, signature_key) = peers(&group)?
            .into_iter()
            .find(|(peer_uuid, _)| *peer_uuid == user_uuid)
            .ok_or(MlsError::UnexpectedMembers)?;

        self.pins.verify_or_pin(&user_uuid, signature_key.as_ref())
    }

    /// Checks each of `expected_members` against the key pinned for them, if
    /// any, provided the group still holds exactly this user and them. Pins
    /// nobody.
    ///
    /// What [`pin_members`](Self::pin_members) checks, for a host about to
    /// trust them with something before it is known whether that lands: for
    /// a contact request, the acceptance the host sends. The request's sender
    /// is pinned only once the server has taken it: pinned before, they would
    /// stay pinned by an acceptance that was never taken.
    ///
    /// # Errors
    ///
    /// * `MlsError::UnexpectedMembers` - If the members are no longer exactly
    ///   this user and `expected_members`.
    /// * `MlsError::IdentityKeyMismatch` - If a different key is pinned for one
    ///   of them.
    /// * `MlsError::InvalidCredential` - If a member's credential is malformed.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - If a stored pin fails authentication.
    pub fn verify_members(&self, expected_members: Vec<String>) -> Result<(), MlsError> {
        let group = self.locked()?;

        expected_peers(&group, expected_members)?
            .iter()
            .try_for_each(|(user_uuid, signature_key)| {
                self.pins.verify(user_uuid, signature_key.as_ref())
            })
    }

    /// Whether a Commit is waiting to be applied or discarded.
    ///
    /// After a restart this being true means a Commit was produced but its fate
    /// was never recorded. The host has to establish whether the server accepted
    /// it before calling [`apply_pending_commit`](Self::apply_pending_commit) or
    /// [`clear_pending_commit`](Self::clear_pending_commit).
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    pub fn has_pending_commit(&self) -> Result<bool, MlsError> {
        Ok(self.locked()?.has_pending_commit())
    }

    /// The GroupInfo of the epoch the group is in, for a member who lost their
    /// state to rejoin the group from, see
    /// [`MlsClient::rejoin_group`].
    ///
    /// It describes the group as this member holds it, signed by them: its
    /// context, the ratchet tree, which the DuckCount API does not store, and
    /// the public key an external commit is built with, from which a Commit
    /// from outside the group can be made for this epoch, and for no other.
    /// Its context holds no extension, and it carries nothing of what the
    /// group writes: the server it goes through, unsealed, learns the
    /// members' user UUIDs and public keys from it, and nothing it could read
    /// the group with. Nobody else can come in with it either, whoever hands
    /// it on: members take nothing from outside the group but a member's
    /// resync of their own leaf, which only whoever holds that member's
    /// signature key can sign, see
    /// [`process_incoming_message`](Self::process_incoming_message).
    ///
    /// A Commit of this user's pending changes nothing of it: it is of the
    /// epoch the group is in until the Commit is applied. Once a Commit is
    /// applied, from anybody, the GroupInfo describes an epoch that ended, and
    /// a Commit built from it is refused by every member.
    ///
    /// [`MlsClient::rejoin_group`]: crate::cryptography::mls::client::MlsClient::rejoin_group
    ///
    /// # Returns
    ///
    /// * `Result<Vec<u8>, MlsError>` - The serialised GroupInfo message.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If the GroupInfo cannot be built or
    ///   signed.
    pub fn rejoin_group_info(&self) -> Result<Vec<u8>, MlsError> {
        let group = self.locked()?;

        group
            .group_info_message_allowing_ext_commit(true)?
            .to_bytes()
            .map_err(Into::into)
    }

    /// Adds members to the group.
    ///
    /// Produces the Commit for the members already in the group and the one
    /// Welcome every new member joins from, exactly the body of
    /// `POST /groups/{uuid}/members`. The Commit stays pending until the server
    /// accepts it. Each new member's signature key is pinned to them either way.
    ///
    /// # Arguments
    ///
    /// * `invitees` - The user UUID and fetched key package of each new member.
    /// * `welcome_payload` - What to hand the new members, if anything, as
    ///   [`MlsClient::create_group`] does. The members already in the group
    ///   can read it too.
    ///
    /// [`MlsClient::create_group`]: crate::cryptography::mls::client::MlsClient::create_group
    ///
    /// # Returns
    ///
    /// * `Result<AddMembersOutput, MlsError>` - The Commit and the Welcome.
    ///
    /// # Errors
    ///
    /// * `MlsError::TooManyMembers` - If the group would hold more than
    ///   [`MAX_GROUP_MEMBERS`] members. Nothing is built.
    /// * `MlsError::UnexpectedMembers` - If a member's proposal to add somebody
    ///   is held for this epoch, which the Commit would add as well. Nothing is
    ///   built.
    /// * `MlsError::GroupStateTooLarge` - If the group would grow past the most a
    ///   group may store.
    /// * `MlsError::UnusableKeyPackages` - Naming every invitee whose key
    ///   package cannot be used, see
    ///   [`validate_invitees`](lidory_crypto_core::mls::invitation::validate_invitees).
    ///   Nothing is built.
    /// * `MlsError::IdentityKeyMismatch` - If an invitee's signature key differs
    ///   from the one pinned for them.
    /// * `MlsError::UnmatchedWelcome` - If an invitee has no secret in the Welcome.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If `invitees` is empty (nothing is built),
    ///   a Commit is already pending, or the Commit cannot be built.
    /// * `MlsError::StorageFailed` - If the pending state cannot be stored.
    pub fn add_members(
        &self,
        invitees: Vec<InviteeKeyPackage>,
        welcome_payload: Option<Vec<u8>>,
    ) -> Result<AddMembersOutput, MlsError> {
        self.add_members_with_extensions(invitees, welcome_payload_extensions(welcome_payload))
    }

    /// Removes members from the group.
    ///
    /// The Commit is for `DELETE /groups/{uuid}/members` and stays pending until
    /// the server accepts it. The server delivers it to the removed members too,
    /// which is what lets their clients see they are out.
    ///
    /// # Arguments
    ///
    /// * `user_uuids` - The users to remove.
    ///
    /// # Returns
    ///
    /// * `Result<Vec<u8>, MlsError>` - The Commit to distribute.
    ///
    /// # Errors
    ///
    /// * `MlsError::GroupStateTooLarge` - If the group would grow past the most a
    ///   group may store.
    /// * `MlsError::MemberNotFound` - If a UUID is not a current member.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If the list is empty (nothing is built), a
    ///   Commit is already pending, or the list names this user (leaving is
    ///   [`propose_self_remove`](Self::propose_self_remove), not a removal).
    /// * `MlsError::StorageFailed` - If the pending state cannot be stored.
    pub fn remove_members(&self, user_uuids: Vec<String>) -> Result<Vec<u8>, MlsError> {
        let mut group = self.locked()?;

        // Before anything is built, as in `add_members`: mls-rs would build an
        // update the host never asked for, and keep it pending.
        if user_uuids.is_empty() {
            return Err(MlsError::ProtocolFailed(
                "A commit removing nobody removes nobody.".to_string(),
            ));
        }

        // Indices are resolved up front: the roster cannot be queried once the
        // commit builder holds a mutable borrow of the group.
        let indices = user_uuids
            .iter()
            .map(|user_uuid| {
                group
                    .member_with_identity(user_uuid.as_bytes())
                    .map(|member| member.index)
                    .map_err(|_| MlsError::MemberNotFound(user_uuid.clone()))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mut commit_builder = group.commit_builder();

        for index in indices {
            commit_builder = commit_builder.remove_member(index)?;
        }

        let commit_output = commit_builder.build()?;

        // As the group it removes them from, which it is until applied.
        let member_count = member_count(&group);

        store_within(&mut group, Allowance::BuildingCommit(member_count))?;

        commit_output.commit_message.to_bytes().map_err(Into::into)
    }

    /// Rotates this member's own key material.
    ///
    /// Nothing about the membership changes; what changes is that any secret an
    /// attacker may have captured stops being useful, which is the whole point
    /// of doing it periodically. The DuckCount API stores such a Commit only
    /// through `POST /groups/{uuid}/commits/replacement`: the creator's device
    /// sends one there when it replaces a Commit nobody could apply and has
    /// nobody to remove with it. `POST /groups/{uuid}/messages` refuses it, see
    /// the module documentation on concurrent commits.
    ///
    /// Members holding to a commit policy, see
    /// [`process_incoming_message`](Self::process_incoming_message), refuse it
    /// from anybody but the group's creator.
    ///
    /// # Returns
    ///
    /// * `Result<Vec<u8>, MlsError>` - The Commit to distribute.
    ///
    /// # Errors
    ///
    /// * `MlsError::GroupStateTooLarge` - If the group would grow past the most a
    ///   group may store.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If a Commit is already pending, or the
    ///   Commit cannot be built.
    /// * `MlsError::StorageFailed` - If the pending state cannot be stored.
    pub fn update(&self) -> Result<Vec<u8>, MlsError> {
        let mut group = self.locked()?;

        let commit_output = group.commit(Vec::new())?;

        let member_count = member_count(&group);

        store_within(&mut group, Allowance::BuildingCommit(member_count))?;

        commit_output.commit_message.to_bytes().map_err(Into::into)
    }

    /// Proposes this user's own removal from the group.
    ///
    /// # Warning
    ///
    /// This returns a **proposal**, not a Commit. RFC 9420 does not let a member
    /// commit their own removal, so the user stays in the group until a
    /// remaining member commits it. No route of the DuckCount API stores the
    /// proposal, `POST /groups/{uuid}/messages` refusing it as it refuses a
    /// Commit, see the module documentation on concurrent commits: a user who
    /// leaves a group or deletes their account is listed to its members as
    /// departed instead, and a remaining member commits their removal.
    ///
    /// Members holding to a commit policy, see
    /// [`process_incoming_message`](Self::process_incoming_message), refuse it:
    /// there, the user is out once a member commits their removal, the
    /// group's creator or, once the user has departed, any member.
    ///
    /// # Returns
    ///
    /// * `Result<Vec<u8>, MlsError>` - The proposal to distribute.
    ///
    /// # Errors
    ///
    /// * `MlsError::GroupStateTooLarge` - If the group would grow past the most a
    ///   group may store.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If this user has already proposed their
    ///   own removal in this epoch.
    /// * `MlsError::StorageFailed` - If the state cannot be stored.
    pub fn propose_self_remove(&self) -> Result<Vec<u8>, MlsError> {
        let mut group = self.locked()?;

        let proposal = group.propose_self_remove(Vec::new())?;

        store(&mut group)?;

        proposal.to_bytes().map_err(Into::into)
    }

    /// Encrypts a payload for the group.
    ///
    /// The payload is opaque to MLS: DuckCount uses it to broadcast per-expense
    /// encryption keys, but anything fits.
    ///
    /// # Arguments
    ///
    /// * `payload` - The plaintext to encrypt.
    ///
    /// # Returns
    ///
    /// * `Result<Vec<u8>, MlsError>` - The ciphertext for `POST /groups/{uuid}/messages`.
    ///
    /// # Errors
    ///
    /// * `MlsError::GroupStateTooLarge` - If the group would grow past the most a
    ///   group may store. While a Commit of this user's is pending, this can
    ///   be for the room the Commit takes, and the payload is then sent once
    ///   the Commit is applied or discarded, see [`MlsError::GroupStateTooLarge`].
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If proposals are pending and must be
    ///   committed first, or encryption fails.
    /// * `MlsError::StorageFailed` - If the advanced state cannot be stored.
    pub fn encrypt_application_message(&self, payload: Vec<u8>) -> Result<Vec<u8>, MlsError> {
        let mut group = self.locked()?;

        let message = group.encrypt_application_message(&payload, Vec::new())?;

        store(&mut group)?;

        message.to_bytes().map_err(Into::into)
    }

    /// Processes one message drained from the group's queue.
    ///
    /// An application message is read whichever member sent it. A Commit is
    /// applied and a Proposal kept, whichever member sent them, unless
    /// `policy` says who may change the group: its creator, whose Commits are
    /// applied whatever they change, and any other member only to remove
    /// exactly the departed members the server stored the Commit with. Any
    /// other Commit is then refused, and so is every Proposal, the creator's
    /// own included. A group whose members never change is read with
    /// [`read_application_message`](Self::read_application_message) instead.
    ///
    /// The members of a group the DuckCount API holds name its creator, who
    /// adds and removes members. A Commit from anybody else would add or
    /// remove whoever they chose, but for one removing members who left the
    /// group or deleted their account: those still read whatever the group
    /// writes until somebody commits their removal, which, were it the
    /// creator's alone to commit, would wait for as long as the creator's
    /// phone is offline, days on end at times. Any member's removal of them is
    /// therefore applied, provided it removes the members the server stored it
    /// with, the policy's `departed_uuids`, all of them and nobody else. The
    /// server stores such a Commit only through `DELETE /groups/{uuid}/departed`,
    /// once it has checked each member it names has departed, and counts them
    /// as removed from then on: a Commit removing only some of them would
    /// leave in the tree the leaf of a member the server counts as gone, which
    /// nobody could then remove. Every member refuses it, deciding on the
    /// server's list for that message and not on their own view of who has
    /// departed, so all decide alike, and the creator replaces it. With any
    /// other message the server names nobody, and any member's Commit but the
    /// creator's is refused.
    ///
    /// Who has departed is the server's word, as it is the server that tells
    /// of a leave: a server naming somebody who never left lets any member
    /// remove them, which is no more than the server can do already, since
    /// whatever reaches a member is the server's to deliver.
    ///
    /// A Commit from outside the group is taken where `policy` is given, and
    /// only as a member's resync of their own leaf: the Commit a member whose
    /// state a log-out took rejoins the group with, see
    /// [`MlsClient::rejoin_group`], which removes the leaf they had and seats
    /// one naming them under the signature key it held, and changes nothing
    /// else. Any member may rejoin so, the creator as anybody else, and the
    /// group holds the same members once it is applied. Anything else from
    /// outside the group is refused as a Commit the policy does not allow: a
    /// new member seating themselves, which is how the server, or anybody
    /// else holding a GroupInfo a member exported, would have read what the
    /// group writes, and a member's leaf taken by somebody else, or under
    /// another key. So is a resync the server stored with departed members.
    /// Without a policy, nothing from outside the group is taken.
    ///
    /// [`MlsClient::rejoin_group`]: crate::cryptography::mls::client::MlsClient::rejoin_group
    ///
    /// A Proposal is of no use to the creator, who commits what they change
    /// themselves: kept, it would stop the group sending until somebody
    /// committed it, and be committed along with the creator's next change,
    /// adding or removing somebody they never chose. A departing member's
    /// proposal to remove themselves goes the same way: it is for a member
    /// still in the group to remove them.
    ///
    /// A Commit the policy does not allow is refused before mls-rs checks
    /// anything it carries, the members it adds or updates above all: whoever
    /// may not commit it gets no other error than this one out of it, nor one
    /// naming a member of their choosing, such as an `IdentityKeyMismatch` for
    /// a contact of this user's whose key never changed. Only what fails
    /// before mls-rs gets to what the Commit changes, authentication above
    /// all, is refused otherwise, with an error that names nobody. A removal
    /// of the departed whose update path gives its committer a leaf other
    /// than theirs, a signature key of their own making or another member's
    /// name, is refused with this error too, by every member alike, before
    /// that leaf is checked against any pin: left to the pins, it would be
    /// refused one way by the members who have a key pinned for whoever it
    /// names, the creator among them for anybody they seated, and another way
    /// by the rest, and the creator, waiting on it, would never replace it.
    ///
    /// A refused message stores nothing and leaves the group as it was, a
    /// Commit of this user's still pending included: the next message is
    /// processed as if it had never come.
    ///
    /// # Warning
    ///
    /// Messages must be processed in the order the server returned them
    /// (ascending id). Out of order, a Commit will be rejected and the group
    /// left behind (see the module documentation on concurrent commits).
    ///
    /// # Arguments
    ///
    /// * `message` - The ciphertext from `GET /groups/{uuid}/messages`.
    /// * `policy` - Whose Commits are applied, by user UUIDs in canonical
    ///   hyphenated lowercase form, with the departed members the server
    ///   stored this message with, or `None` to apply any member's, and keep
    ///   their Proposals.
    ///
    /// # Returns
    ///
    /// * `Result<ProcessedMessage, MlsError>` - What the message turned out to be.
    ///
    /// # Errors
    ///
    /// * `MlsError::UnauthorizedChange` - If `policy` is given and the message
    ///   is a Commit it does not allow, one from a member other than the
    ///   creator whose update path does not keep the leaf they had included,
    ///   a Commit from outside the group other than a member's resync of
    ///   their own leaf, or a Proposal. Nothing is stored.
    /// * `MlsError::InvalidMessage` - If the message cannot be parsed, or was not
    ///   encrypted to the group, and is not a Commit from outside it where
    ///   `policy` is given.
    /// * `MlsError::GroupStateTooLarge` - If what the message did would grow
    ///   the group past the most a group may store. While a Commit of this
    ///   user's is pending, this can be for the room the Commit takes, and the
    ///   message is then read once the Commit is applied or discarded: keep it
    ///   until then, see [`MlsError::GroupStateTooLarge`].
    /// * `MlsError::IdentityKeyMismatch` - If a member's signature key differs
    ///   from the one pinned for them: a member the Commit adds or updates,
    ///   from the creator if `policy` is given.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If the message belongs to another group, is
    ///   for an epoch too old to still be retained, or fails authentication,
    ///   or if it is a Commit whose committer's update path holds a signature
    ///   key other than the one their leaf had, from the creator if `policy`
    ///   is given, and no key is pinned for them, or a Commit from outside
    ///   the group for an epoch other than the one it is in, as a second one
    ///   built from the GroupInfo another was is, or carrying a proposal of a
    ///   type some member does not support, as any custom one is.
    /// * `MlsError::StorageFailed` - If the resulting state cannot be stored.
    pub fn process_incoming_message(
        &self,
        message: Vec<u8>,
        policy: Option<CommitPolicy>,
    ) -> Result<ProcessedMessage, MlsError> {
        self.process_incoming_message_with_rule(
            message,
            policy.map(|policy| Box::new(policy) as Box<dyn CommitRule>),
        )
    }

    /// Reads one application message, refusing anything else before it can
    /// change the group.
    ///
    /// For a group whose members are settled once it is created or joined,
    /// such as one shared with a single peer. A member could otherwise commit
    /// somebody else in behind the roster [`MlsClient::join_group`] checked, or
    /// leave a Proposal pending, which stops the group sending until somebody
    /// commits it.
    ///
    /// A message that would grow the group past the most a group may store is
    /// refused as well: mls-rs keeps a key for every generation its sender
    /// skipped, and a peer skipping as many as allowed, message after message,
    /// would otherwise grow the group without end.
    ///
    /// [`MlsClient::join_group`]: crate::cryptography::mls::client::MlsClient::join_group
    ///
    /// # Arguments
    ///
    /// * `message` - The ciphertext a peer sent to the group.
    ///
    /// # Returns
    ///
    /// * `Result<ApplicationMessage, MlsError>` - The plaintext and its sender.
    ///
    /// # Errors
    ///
    /// * `MlsError::InvalidMessage` - If the message cannot be parsed, or is
    ///   not an application message encrypted to the group.
    /// * `MlsError::GroupStateTooLarge` - If reading the message would grow the
    ///   group past the most a group may store.
    /// * `MlsError::InvalidCredential` - If the sender's credential is malformed.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If the message belongs to another group, is
    ///   for an epoch too old to still be retained, or fails authentication.
    /// * `MlsError::StorageFailed` - If the sender's pin cannot be read, or the
    ///   resulting state cannot be stored.
    /// * `MlsError::StorageIntegrityFailed` - If the sender's stored pin fails
    ///   authentication.
    pub fn read_application_message(
        &self,
        message: Vec<u8>,
    ) -> Result<ApplicationMessage, MlsError> {
        let message = MlsMessage::from_bytes(&message).map_err(|_| MlsError::InvalidMessage)?;

        // mls-rs applies a Commit and keeps a Proposal as it reads them, so what
        // the message is has to be known first. A PrivateMessage names its
        // content type in the clear, and its content is read as the type named:
        // a member who labels anything else an application message only sends
        // an application message, and a relay that relabels one fails its
        // authentication. This also refuses a PublicMessage, see
        // `process_incoming_message`.
        let is_application_message = matches!(
            message.description(),
            MlsMessageDescription::PrivateProtocolMessage {
                content_type: ContentType::Application,
                ..
            }
        );

        if !is_application_message {
            return Err(MlsError::InvalidMessage);
        }

        self.change_and_store(|group| {
            // Only there for the match to be exhaustive, the content being read
            // as the type checked above. It returns before anything is stored
            // all the same.
            let ReceivedMessage::ApplicationMessage(description) =
                group.process_incoming_message(message)?
            else {
                return Err(MlsError::ProtocolFailed(
                    "An application message was read as something else.".to_string(),
                ));
            };

            self.application_message(group, &description)
        })
    }

    /// Applies the pending Commit, after the server accepted it.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If no Commit is pending.
    /// * `MlsError::StorageFailed` - If the new state cannot be stored.
    pub fn apply_pending_commit(&self) -> Result<(), MlsError> {
        let mut group = self.locked()?;

        let members_before = member_count(&group);

        group.apply_pending_commit()?;
        store_applied(&mut group, members_before)?;

        Ok(())
    }

    /// Discards the pending Commit, after the server rejected it.
    ///
    /// The group stays in its current epoch, and the change can be reissued.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::StorageFailed` - If the state cannot be stored.
    pub fn clear_pending_commit(&self) -> Result<(), MlsError> {
        let mut group = self.locked()?;

        group.clear_pending_commit();

        // As building the Commit was, which this ends. Building it took the
        // key the Commit is encrypted with, a few hundred bytes the group
        // keeps, and held to what it may store at rest, a group as full as it
        // may be would keep its Commit pending for good. It may then be past
        // that by as much, and refuse what it would store at rest until its
        // next Commit is applied.
        let member_count = member_count(&group);

        store_within(&mut group, Allowance::BuildingCommit(member_count))?;

        Ok(())
    }
}

/// Deliberately opaque: the group holds the epoch secrets protecting every
/// message in it, none of which may reach a log.
impl std::fmt::Debug for MlsGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlsGroup").finish_non_exhaustive()
    }
}

impl MlsGroup {
    /// Wraps a loaded mls-rs group. `pins` is where [`add_members`](Self::add_members),
    /// [`pin_members`](Self::pin_members) and [`pin_member`](Self::pin_member)
    /// record the keys they pin, and `profile` the one of the client that
    /// loaded it.
    pub(crate) fn new(
        group: Group<DuckCountMlsConfig>,
        pins: IdentityPinStore,
        profile: &'static MlsProfile,
    ) -> Self {
        MlsGroup {
            group: Mutex::new(group),
            pins,
            profile,
        }
    }

    /// What the MLS exporter derives in the epoch the group is in (RFC 9420,
    /// section 8.5): `len` bytes under `label`, with `context`. Every member
    /// in the epoch derives the same secret, and what is exported under one
    /// label is independent of what is exported under any other.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If the secret cannot be derived.
    pub fn export_secret(
        &self,
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, MlsError> {
        let group = self.locked()?;

        exported_secret(&group, label, context, len)
    }

    /// [`export_secret`](Self::export_secret) in the epoch the pending Commit
    /// leads to, derived from a copy of the group with the Commit applied,
    /// which is dropped once the secret is read: nothing is stored, and the
    /// Commit stays pending.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If no Commit is pending, or the secret
    ///   cannot be derived.
    /// * `MlsError::StorageFailed` - If the host storage fails as the epochs
    ///   the group retains are looked up, which applying the Commit does.
    pub fn export_secret_after_pending_commit(
        &self,
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, MlsError> {
        // mls-rs keeps what applying a Commit writes, the record of the epoch
        // it ends above all, in the group until the group is written to
        // storage, which the copy never is.
        let mut next = self.locked()?.clone();

        next.apply_pending_commit()?;

        exported_secret(&next, label, context, len)
    }

    /// [`add_members`](Self::add_members), handing the new members
    /// `group_info_extensions` in the GroupInfo their Welcome carries rather
    /// than DuckCount's payload. The members already in the group can read
    /// them too.
    ///
    /// # Errors
    ///
    /// As [`add_members`](Self::add_members), and:
    ///
    /// * `MlsError::ProtocolFailed` - If `group_info_extensions` holds one of
    ///   the type a group's nonce travels in, see
    ///   [`GroupIdScheme::check_group_info_extensions`](lidory_crypto_core::mls::group_id::GroupIdScheme::check_group_info_extensions).
    ///   Nothing is built.
    pub fn add_members_with_extensions(
        &self,
        invitees: Vec<InviteeKeyPackage>,
        group_info_extensions: ExtensionList,
    ) -> Result<AddMembersOutput, MlsError> {
        let mut group = self.locked()?;

        // Before anything is built: refused once built, the Commit would stay
        // pending in memory, and stop this group making any other.
        if invitees.is_empty() {
            return Err(MlsError::ProtocolFailed(
                "A commit adding nobody produces no Welcome.".to_string(),
            ));
        }

        self.profile
            .group_ids
            .check_group_info_extensions(&group_info_extensions)?;

        // mls-rs commits every proposal held for the epoch along with the
        // invitees, and any member can have proposed adding somebody: the
        // Commit would add them too, uncounted, and the Welcome open for them.
        if group
            .get_cached_proposals()
            .iter()
            .any(|cached| matches!(cached.proposal(), Proposal::Add(_)))
        {
            return Err(MlsError::UnexpectedMembers);
        }

        let member_count = member_count(&group) + invitees.len();

        if member_count > self.profile.group_state_limits.max_members {
            return Err(MlsError::TooManyMembers);
        }

        let invitees = validate_invitees(invitees)?;

        let mut commit_builder = group
            .commit_builder()
            .set_group_info_ext(group_info_extensions);

        for invitee in &invitees {
            commit_builder = commit_builder.add_member(invitee.key_package.clone())?;
        }

        let commit_output = commit_builder.build()?;

        // Checked before anything is persisted, as in `MlsClient::create_group`.
        let welcome = shared_welcome(&commit_output.welcome_messages, &invitees)?;

        pin_invitees(&self.pins, &invitees)?;

        // As the group the Commit makes: the state it keeps pending is that
        // group's, beside the one it is now.
        store_within(&mut group, Allowance::BuildingCommit(member_count))?;

        Ok(AddMembersOutput {
            commit: commit_output.commit_message.to_bytes()?,
            welcome,
        })
    }

    /// [`process_incoming_message`](Self::process_incoming_message), holding
    /// the group to `rule` rather than to a [`CommitPolicy`].
    ///
    /// With a rule, every Proposal is refused, a member's Commit from within
    /// the group is taken as the rule judges it, see
    /// [`CommitRule::judge_member_commit`], and a Commit from outside the
    /// group only as a member's resync of their own leaf, where the rule
    /// allows one, see [`CommitRule::allows_resync`]. Without one, any
    /// member's Commit is applied and their Proposals kept, and nothing from
    /// outside the group is taken.
    ///
    /// # Errors
    ///
    /// As [`process_incoming_message`](Self::process_incoming_message), with
    /// `rule` for `policy`, and any error the rule refuses a Commit with.
    pub fn process_incoming_message_with_rule(
        &self,
        message: Vec<u8>,
        rule: Option<Box<dyn CommitRule>>,
    ) -> Result<ProcessedMessage, MlsError> {
        let message = MlsMessage::from_bytes(&message).map_err(|_| MlsError::InvalidMessage)?;

        // Members encrypt their commits and proposals as well as their application
        // messages (see `mls_rules` in config.rs), so one never sends a PublicMessage.
        // What arrives as one comes from outside the group: mls-rs takes in an Add
        // proposal from a would-be member, signed by nothing but the key package it
        // carries and needing only the group id and epoch, which travel in the clear.
        // Kept pending, it would stop the group sending anything until committed.
        //
        // But for a Commit from outside the group, which RFC 9420 has travel as a
        // PublicMessage: a member coming back after a log-out took their state
        // rejoins with one, see `MlsClient::rejoin_group`. It is let through where a
        // rule is held alone, as for a group the DuckCount API holds, and nothing is
        // then taken from outside the group but a member's resync of their own leaf,
        // see `allows_rejoin` in config.rs. A channel or a contact request, whose
        // members never change, takes none.
        let is_external_commit = matches!(
            message.description(),
            MlsMessageDescription::PublicProtocolMessage {
                content_type: ContentType::Commit,
                sender: Sender::NewMemberCommit,
                ..
            }
        );

        if message.wire_format() != WireFormat::PrivateMessage
            && !(rule.is_some() && is_external_commit)
        {
            return Err(MlsError::InvalidMessage);
        }

        let refuses_proposals = rule.is_some();

        self.change_and_store(|group| {
            let received = with_commit_rule(rule, || group.process_incoming_message(message))?;

            let processed = match received {
                ReceivedMessage::ApplicationMessage(description) => {
                    let read = self.application_message(group, &description)?;

                    ProcessedMessage::ApplicationMessage {
                        sender_user_uuid: read.sender_user_uuid,
                        payload: read.payload,
                        is_sender_pinned: read.is_sender_pinned,
                    }
                }
                ReceivedMessage::Commit(description) => ProcessedMessage::Commit {
                    // Read once mls-rs has processed the Commit, from the leaf
                    // it was sent from, which is still the committer's: mls-rs
                    // refuses a Commit removing its own committer, and lets a
                    // member's leaf pass to nobody else, see `valid_successor`
                    // in `pinning_provider.rs`. A member rejoining from outside
                    // the group is read from the leaf they took, which mls-rs
                    // names as the one the Commit was sent from.
                    committer_user_uuid: Self::member_uuid(group, description.committer),
                    epoch: group.current_epoch(),
                    removed_self: matches!(description.effect, CommitEffect::Removed { .. }),
                },
                ReceivedMessage::Proposal(_) if refuses_proposals => {
                    return Err(MlsError::UnauthorizedChange);
                }
                ReceivedMessage::Proposal(description) => ProcessedMessage::Proposal {
                    sender_user_uuid: match description.sender {
                        mls_rs::group::ProposalSender::Member(index) => {
                            Self::member_uuid(group, index)
                        }
                        _ => None,
                    },
                },
                _ => ProcessedMessage::Ignored,
            };

            Ok(processed)
        })
    }

    /// Runs `change` on the group and stores what it did, leaving the group as
    /// it was, in memory as in storage, when the change fails or is refused
    /// for its size.
    ///
    /// mls-rs advances the group as it reads, keys skipped included, before
    /// anything is stored. Left in memory, a change that was not stored would
    /// be stored by whichever operation comes next, or, refused for its size,
    /// make that one fail as well. Any other storage failure keeps the change
    /// in memory, as storage may hold part of it already: epoch records are
    /// written before the state.
    fn change_and_store<T>(
        &self,
        change: impl FnOnce(&mut Group<DuckCountMlsConfig>) -> Result<T, MlsError>,
    ) -> Result<T, MlsError> {
        let mut group = self.locked()?;

        let before = group.clone();
        let members_before = member_count(&group);

        let value = match change(&mut group) {
            Ok(value) => value,
            Err(error) => {
                *group = before;

                return Err(error);
            }
        };

        // A message read changes no member, and a Commit applied is stored
        // as the larger group, the one it ends or the one it makes.
        match store_applied(&mut group, members_before) {
            Ok(()) => Ok(value),
            Err(error) => {
                // Refused before anything was written.
                if matches!(error, MlsError::GroupStateTooLarge) {
                    *group = before;
                }

                Err(error)
            }
        }
    }

    /// The application message `description` describes, with who sent it.
    fn application_message(
        &self,
        group: &Group<DuckCountMlsConfig>,
        description: &ApplicationMessageDescription,
    ) -> Result<ApplicationMessage, MlsError> {
        let sender = group
            .member_at_index(description.sender_index)
            .ok_or_else(|| {
                MlsError::ProtocolFailed(
                    "An application message came from an unknown member.".to_string(),
                )
            })?;

        let sender_user_uuid = user_uuid_from(&sender.signing_identity.credential)?;

        let is_sender_pinned = self.pins.pinned_key(&sender_user_uuid)?.as_deref()
            == Some(sender.signing_identity.signature_key.as_ref());

        Ok(ApplicationMessage {
            sender_user_uuid,
            payload: description.data().to_vec(),
            is_sender_pinned,
        })
    }

    /// Takes the group lock.
    fn locked(&self) -> Result<MutexGuard<'_, Group<DuckCountMlsConfig>>, MlsError> {
        self.group.lock().map_err(|_| MlsError::LockPoisoned)
    }

    /// The group's GroupInfo, tree included, for a test to play somebody outside it with.
    #[cfg(test)]
    pub(crate) fn group_info(&self) -> MlsMessage {
        self.locked().unwrap().group_info_message(true).unwrap()
    }

    /// Resolves a leaf index to the user UUID at that position, if anyone is
    /// there.
    fn member_uuid(group: &Group<DuckCountMlsConfig>, index: u32) -> Option<String> {
        group
            .member_at_index(index)
            .and_then(|member| user_uuid_from(&member.signing_identity.credential).ok())
    }
}

/// The label every content key is exported under, see
/// [`MlsGroup::content_key`].
///
/// What MLS exports under one label is independent of what it exports under
/// any other, so nothing else a DuckCount group exports, now or later, is ever
/// one of these keys.
const CONTENT_KEY_LABEL: &[u8] = b"DuckCount 1.0 Group content key";

/// The length of a content key, in bytes: a 256-bit key, for the AEAD the
/// group's information and expenses are sealed with.
const CONTENT_KEY_LEN: usize = 32;

/// What the MLS exporter derives in the epoch `group` is in, see
/// [`MlsGroup::export_secret`].
///
/// # Errors
///
/// * `MlsError::ProtocolFailed` - If the secret cannot be derived.
fn exported_secret(
    group: &Group<DuckCountMlsConfig>,
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Vec<u8>, MlsError> {
    let secret = group.export_secret(label, context, len)?;

    Ok(secret.as_bytes().to_vec())
}

/// Stores `group` at rest, holding it to what a group of the members it has
/// may store but as it builds a Commit, see
/// [`GroupStateLimits::max_len_at_rest`](crate::cryptography::mls::storage::group_state::GroupStateLimits::max_len_at_rest).
///
/// A group holding a pending Commit is held to it too, the Commit included:
/// an addition many times the group's size, or any Commit of a large group,
/// may leave no room for what reading or sending a message stores meanwhile,
/// which is then refused until the Commit is applied or discarded.
///
/// # Errors
///
/// * `MlsError::GroupStateTooLarge` - If the group is past what it may store.
/// * `MlsError::StorageFailed` - If the host storage fails.
pub(crate) fn store(group: &mut Group<DuckCountMlsConfig>) -> Result<(), MlsError> {
    let member_count = member_count(group);

    store_within(group, Allowance::AtRest(member_count))
}

/// Stores `group` at rest once a Commit was applied to it, or could have
/// been, holding it to what the larger of the group of `members_before`
/// members and the group it is now may store.
///
/// The record of the epoch a Commit ends goes with it, holding what the group
/// took in as it was then, see
/// [`GroupStateLimits::max_len_at_rest`](crate::cryptography::mls::storage::group_state::GroupStateLimits::max_len_at_rest).
///
/// # Errors
///
/// * `MlsError::GroupStateTooLarge` - If the group is past what it may store.
/// * `MlsError::StorageFailed` - If the host storage fails.
fn store_applied(
    group: &mut Group<DuckCountMlsConfig>,
    members_before: usize,
) -> Result<(), MlsError> {
    let member_count = members_before.max(member_count(group));

    store_within(group, Allowance::AtRest(member_count))
}

/// Stores `group`, holding it to `allowance`.
///
/// # Errors
///
/// * `MlsError::GroupStateTooLarge` - If the group is past what it may store.
/// * `MlsError::StorageFailed` - If the host storage fails.
fn store_within(
    group: &mut Group<DuckCountMlsConfig>,
    allowance: Allowance,
) -> Result<(), MlsError> {
    with_allowance(allowance, || group.write_to_storage()).map_err(Into::into)
}

/// How many members `group` holds, in the epoch it is in.
fn member_count(group: &Group<DuckCountMlsConfig>) -> usize {
    group.roster().members_iter().count()
}

/// The members of `group` other than this user, with their signature keys,
/// sorted by user UUID.
///
/// # Errors
///
/// * `MlsError::InvalidCredential` - If a member's credential is malformed.
pub(crate) fn peers(
    group: &Group<DuckCountMlsConfig>,
) -> Result<Vec<(String, SignaturePublicKey)>, MlsError> {
    let mut peers = Vec::new();

    for member in group.roster().members() {
        if member.index != group.current_member_index() {
            let user_uuid = user_uuid_from(&member.signing_identity.credential)?;

            peers.push((user_uuid, member.signing_identity.signature_key));
        }
    }

    peers.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));

    Ok(peers)
}

/// The members of `group` other than this user, with their signature keys,
/// provided they are exactly `expected_members`.
///
/// Comparing sorted lists is exact because mls-rs refuses a tree in which two
/// leaves share an identity, so each UUID appears on the roster once.
///
/// # Errors
///
/// * `MlsError::UnexpectedMembers` - If the members differ from the expected ones.
/// * `MlsError::InvalidCredential` - If a member's credential is malformed.
pub(crate) fn expected_peers(
    group: &Group<DuckCountMlsConfig>,
    mut expected_members: Vec<String>,
) -> Result<Vec<(String, SignaturePublicKey)>, MlsError> {
    let peers = peers(group)?;

    expected_members.sort_unstable();

    if !peers
        .iter()
        .map(|(user_uuid, _)| user_uuid)
        .eq(&expected_members)
    {
        return Err(MlsError::UnexpectedMembers);
    }

    Ok(peers)
}

/// Pins each of `peers` to the signature key paired with them.
///
/// # Errors
///
/// * `MlsError::IdentityKeyMismatch` - If a different key is pinned for one of them.
/// * `MlsError::StorageFailed` - If the host storage fails.
/// * `MlsError::StorageIntegrityFailed` - If a stored pin fails authentication.
pub(crate) fn pin_peers(
    pins: &IdentityPinStore,
    peers: &[(String, SignaturePublicKey)],
) -> Result<(), MlsError> {
    peers.iter().try_for_each(|(user_uuid, signature_key)| {
        pins.verify_or_pin(user_uuid, signature_key.as_ref())
    })
}
