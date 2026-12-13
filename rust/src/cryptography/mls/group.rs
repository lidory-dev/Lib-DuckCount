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
//! to. Refused because another Commit took its epoch, the group is deleted,
//! and rejoined from a GroupInfo of the epoch the server is in; refused for
//! any other reason, or with its fate unknown, it is rejoined again without
//! being deleted.
//!
//! # Concurrent commits
//!
//! MLS allows exactly one Commit per epoch. Two members committing at once
//! would fork the group, so clients converge on one rule: **the first Commit in
//! server order wins.**
//!
//! The DuckCount API stores one Commit for each epoch of a group it holds, and
//! only through the routes that change the group's members and the one that
//! stores a member's update of their own leaf,
//! `POST /groups/{uuid}/commits/update`: each reads the epoch a Commit is for
//! from its cleartext header, and stores it only for the epoch the group is
//! in, refusing any other with a 409 naming that epoch.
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
//! member's Commit that their device refused, through
//! `POST /groups/{uuid}/commits/replacement`: the server takes back that
//! Commit and every one stored after it, and stores the creator's in their
//! place, for the epoch the first was for, so the group is one epoch past
//! that one however many Commits it took back. A member who refused the
//! first applies the creator's. A member whose device applied the first, as
//! members lacking the pin the creator's device refused it for do, cannot
//! apply the creator's, a Commit for an epoch their group has left, which
//! [`process_incoming_message`](MlsGroup::process_incoming_message) refuses
//! with `MlsError::ProtocolFailed`: their group is under keys the first's
//! committer shares and the creator's group lacks. Their host writes nothing
//! more to it, deletes it and rejoins it, see
//! [`MlsClient::rejoin_group`](crate::cryptography::mls::client::MlsClient::rejoin_group).
//!
//! Such a member's floor stays the highest epoch their device applied, the
//! one it deletes the group at and its `min_epoch`, never lowered on the
//! server's word: they rejoin only from a GroupInfo of that epoch or a later
//! one. Where the server took back one Commit, the creator's makes that
//! epoch again. Where it took back several, the group may be below it, and
//! the creator's device commits updates of its own leaf, see
//! [`update`](MlsGroup::update), one after another until the group is back
//! at the epoch the last Commit taken back made: the DuckCount API lists
//! that epoch as the group's `catch_up_epoch` until a Commit brings the
//! group to it, and meanwhile counts none of the creator's updates against
//! the group's daily allowance. Until the group is back at their floor, a
//! member above the group's epoch has every rejoin fail with
//! `MlsError::InvalidMessage`, a GroupInfo below the floor, and the host
//! keeps its rejoin request and waits for a later GroupInfo, which is no
//! failure for good. A member whose device applied only the first of those
//! Commits is at the group's epoch at once, so their floor does not hold
//! their rejoin back.
//!
//! What such members wrote while the Commits taken back stood is lost: every
//! version and deletion flag they sealed under the content key of an epoch
//! one of those Commits made, see [`content_key`](MlsGroup::content_key), is
//! unreadable to everybody, an existing expense whose latest version it is
//! included. The creator's device never held those keys, the server deletes
//! the key links and key copies it holds for them as it takes the Commits
//! back, and the numbers of those epochs name keys of the creator's branch
//! from then on. However many Commits the server took back, once the
//! group's epoch number again equals the one such a member's group is at,
//! what they write there before reading the creator's Commit is taken under
//! that number, and lost alike: at once for a member whose device applied
//! only the first of those Commits, as where the server took back one, and,
//! for one whose device applied more, once the creator's catch-up updates
//! bring the group there. Where only the creator's device refused the first
//! Commit, as when only the creator pinned another key for its committer,
//! every member but the creator loses what they wrote for as long as the
//! creator took to replace it.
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
//! offline, the update of their own leaf, which changes nobody and heals them,
//! see [`update`](MlsGroup::update), and, from outside the group, the resync
//! of their own leaf that brings them back after a log-out, which changes
//! nobody either. Such a removal has to remove exactly the members the server
//! stored it with, who it checked had departed, and an update or a resync is
//! taken only where it stored it with nobody departed: the host passes their
//! list with each message, and every member decides on it alike, see
//! [`CommitPolicy`]. Every member refuses any other Commit, see
//! [`process_incoming_message`](MlsGroup::process_incoming_message). A refused
//! Commit applies nothing and clears nothing, a Commit of this user's still
//! pending included. What can compete, then, is any two of these: a Commit of
//! the creator's, a member's removal of somebody who departed, a member's
//! update, and a member's rejoin. The one the server stored is the one every
//! member applies, a Commit of their own still pending cleared as they apply
//! it, and a rejoin that lost is deleted and made again, see above.
//!
//! A channel, a group shared with a single peer that the DuckCount API holds
//! no group for, takes each member's update of their own leaf and no other
//! Commit, see [`process_channel_message`](MlsGroup::process_channel_message).
//! Its updates go to the peer as direct messages, through `POST /messages`,
//! which keeps one Commit for each channel and epoch, read from its cleartext
//! header as above, and answers a second with a 409 naming that epoch: two
//! updates the peers build at once compete as Commits in a group do, the
//! first the server stored winning.

#[cfg(doc)]
use lidory_crypto_core::mls::tree_bounds::{self, max_tree_message_len};
use lidory_crypto_core::mls::{
    commit_rule::{CommitRule, SelfUpdateOnly},
    group,
    types::{
        AddMembersOutput, ApplicationMessage, InviteeKeyPackage, MemberInfo, ProcessedMessage,
    },
};
use lidory_crypto_core::signatures::error::MlsError;

#[cfg(doc)]
use crate::cryptography::mls::config::MAX_MESSAGE_LEN;
#[cfg(doc)]
use crate::cryptography::mls::{MAX_GROUP_MEMBERS, client::MlsClient};
use crate::cryptography::mls::{invitation::welcome_payload_extensions, types::CommitPolicy};

/// A group this user belongs to.
///
/// # Threading
///
/// Operations on one group are serialised: they mutate stored state, and
/// interleaving them would corrupt it.
#[derive(uniffi::Object, Debug)]
pub struct MlsGroup(pub(crate) group::MlsGroup);

#[uniffi::export]
impl MlsGroup {
    /// The group's MLS identifier.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    pub fn mls_group_id(&self) -> Result<Vec<u8>, MlsError> {
        self.0.mls_group_id()
    }

    /// The epoch the group is currently in.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    pub fn epoch(&self) -> Result<u64, MlsError> {
        self.0.epoch()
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
        self.0
            .export_secret(CONTENT_KEY_LABEL, group_uuid.as_bytes(), CONTENT_KEY_LEN)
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
        self.0.export_secret_after_pending_commit(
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
        self.0.members()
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
    /// It is also how the host recovers a join that failed once it stored the
    /// group, see [`MlsClient::join_group`].
    ///
    /// [`MlsClient::join_group`]: crate::cryptography::mls::client::MlsClient::join_group
    ///
    /// # Returns
    ///
    /// * `Result<Vec<String>, MlsError>` - The UUIDs of the members nothing
    ///   was pinned for until now, which the host adds to its copy of every
    ///   pin, see [`MlsClient::pinned_signature_key`].
    ///
    /// # Errors
    ///
    /// * `MlsError::UnexpectedMembers` - If the members are no longer exactly
    ///   this user and `expected_members`.
    /// * `MlsError::IdentityKeyMismatch` - If a different key is pinned for one
    ///   of them by now. Nobody is pinned.
    /// * `MlsError::InvalidCredential` - If a member's credential is malformed.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::StorageFailed` - If the host storage fails.
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, the map was rolled back,
    ///   or the identity record holds another key than this client's, see
    ///   [`MlsClient::pin_identity`].
    pub fn pin_members(&self, expected_members: Vec<String>) -> Result<Vec<String>, MlsError> {
        self.0.pin_members(expected_members)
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
    /// member's Commit but one removing members who have departed, a member's
    /// update of their own leaf, or their resync of it, see
    /// [`process_incoming_message`](Self::process_incoming_message). Such a
    /// removal or update seats nobody, one held to its committer's leaf that
    /// adds anybody being refused, and the update path it carries is its
    /// committer's own, held to the key their leaf already had, see
    /// `check_member_committer_leaf` in lidory-crypto-core's `mls::config`,
    /// and a resync seats the member it removes again, under the key their
    /// leaf held, see `allows_rejoin` there, so every key in the tree is
    /// still one the creator seated. And the creator's host seats only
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
    /// already pinned for them is checked instead, and left as it was. The
    /// host adds the key pinned to its copy of every pin, see
    /// [`MlsClient::pinned_signature_key`].
    ///
    /// After a key-change alert, see [`MlsClient::clear_identity_pin`], the
    /// host pins the key the user verified with [`MlsClient::pin_identity`]
    /// instead: this would pin whatever key the tree holds by then, which may
    /// not be that one.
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
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, the map was rolled back,
    ///   or the identity record holds another key than this client's, see
    ///   [`MlsClient::pin_identity`].
    pub fn pin_member(&self, user_uuid: String) -> Result<(), MlsError> {
        self.0.pin_member(user_uuid)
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
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, or the map was rolled
    ///   back.
    pub fn verify_members(&self, expected_members: Vec<String>) -> Result<(), MlsError> {
        self.0.verify_members(expected_members)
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
        self.0.has_pending_commit()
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
    /// a Commit built from it is refused by every member who applied that
    /// one. A member it removed holds that epoch still, sent it or not, until
    /// their host deletes the group, and takes it, see
    /// [`MlsClient::rejoin_group`].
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
        self.0.rejoin_group_info()
    }

    /// Adds members to the group.
    ///
    /// Produces the Commit for the members already in the group and the one
    /// Welcome every new member joins from, exactly the body of
    /// `POST /groups/{uuid}/members`. The Commit stays pending until the server
    /// accepts it. Each new member's signature key is pinned to them either
    /// way, once the pending state is stored, and those nothing was pinned for
    /// before are named in [`AddMembersOutput::newly_pinned_user_uuids`],
    /// which the host adds to its copy of every pin, see
    /// [`MlsClient::pinned_signature_key`].
    ///
    /// # Arguments
    ///
    /// * `invitees` - The user UUID and fetched key package of each new member.
    /// * `welcome_payload` - What to hand the new members, if anything, as
    ///   [`MlsClient::create_group`] does, the Welcome held to the same
    ///   length. The members already in the group can read it too.
    ///
    /// [`MlsClient::create_group`]: crate::cryptography::mls::client::MlsClient::create_group
    ///
    /// # Returns
    ///
    /// * `Result<AddMembersOutput, MlsError>` - The Commit, the Welcome, and
    ///   the new members pinned just now.
    ///
    /// # Errors
    ///
    /// * `MlsError::TooManyMembers` - If the group the Commit makes would hold
    ///   more than [`MAX_GROUP_MEMBERS`] members, departing members whose
    ///   proposals to remove themselves it takes not counted. Nothing is
    ///   built.
    /// * `MlsError::GroupStateTooLarge` - If the group would grow past the most a
    ///   group may store.
    /// * `MlsError::UnusableKeyPackages` - Naming every invitee whose key
    ///   package cannot be used, see
    ///   [`validate_invitees`](lidory_crypto_core::mls::invitation::validate_invitees),
    ///   one past the bounds of [`tree_bounds`] included. Nothing is built.
    /// * `MlsError::IdentityKeyMismatch` - If an invitee's signature key differs
    ///   from the one pinned for them.
    /// * `MlsError::UnmatchedWelcome` - If an invitee has no secret in the Welcome.
    /// * `MlsError::UnauthorizedChange` - If the tree the Commit makes would be
    ///   past the bounds every member holds it to, see [`tree_bounds`]: every
    ///   member would refuse it. The Commit is discarded, and nothing is
    ///   stored.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If `invitees` is empty (nothing is built),
    ///   a Commit is already pending, the Commit cannot be built, or the
    ///   Welcome would be longer than [`max_tree_message_len`] allows, which no
    ///   new member joins from (the Commit is discarded, and nothing is
    ///   stored).
    /// * `MlsError::StorageFailed` - If the pending state cannot be stored,
    ///   which pins nobody, or writing the new members' pins fails once it is,
    ///   which leaves the Commit pending.
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, the map was rolled back,
    ///   or the identity record holds another key than this client's, see
    ///   [`MlsClient::pin_identity`].
    pub fn add_members(
        &self,
        invitees: Vec<InviteeKeyPackage>,
        welcome_payload: Option<Vec<u8>>,
    ) -> Result<AddMembersOutput, MlsError> {
        self.0
            .add_members_with_extensions(invitees, welcome_payload_extensions(welcome_payload))
    }

    /// Removes members from the group.
    ///
    /// The Commit is for `DELETE /groups/{uuid}/members` and stays pending until
    /// the server accepts it. The server delivers it to the removed members too,
    /// which is what lets their clients see they are out.
    ///
    /// A departing member whose proposal to remove themselves this user kept,
    /// which only a group processed without a policy keeps, see
    /// [`process_incoming_message`](Self::process_incoming_message), is
    /// removed by the Commit taking that proposal, as every Commit this user
    /// builds takes it, [`update`](Self::update) included: naming them here as
    /// well removes them all the same.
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
    ///   group may store. A group a client of before let a member's leaf grow
    ///   to hundreds of kilobytes, which froze it then, stays frozen: the
    ///   pending Commit removing them stores a copy of the tree holding that
    ///   leaf, which leaves no room for it, and the group is to be left for a
    ///   new one.
    /// * `MlsError::MemberNotFound` - If a UUID is not a current member.
    /// * `MlsError::UnauthorizedChange` - As on
    ///   [`add_members`](Self::add_members). A group a client of before let
    ///   past the bounds may still take a Commit leaving it no further past
    ///   its member count, its tree's width or its group context's length, see
    ///   [`tree_bounds`]; but a tree holding a node past its bounds takes only
    ///   a Commit removing that node's member.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If the list is empty (nothing is built), a
    ///   Commit is already pending, or the list names this user (leaving is
    ///   [`propose_self_remove`](Self::propose_self_remove), not a removal).
    /// * `MlsError::StorageFailed` - If the pending state cannot be stored.
    pub fn remove_members(&self, user_uuids: Vec<String>) -> Result<Vec<u8>, MlsError> {
        self.0.remove_members(user_uuids)
    }

    /// Rotates this member's own key material.
    ///
    /// Nothing about the membership changes, but for a departing member whose
    /// proposal to remove themselves this user kept, which the Commit takes,
    /// removing them, as every Commit this user builds does; what changes is
    /// that the keys a copy of this device's state holds stop opening later
    /// epochs.
    ///
    /// Only a Commit of this user's own replaces their leaf key: those of
    /// anybody else seal path secrets to keys this user already holds. The
    /// host sends one from time to time, and right after joining from a
    /// last-resort key package, see [`WelcomeInspection::from_last_resort`],
    /// and it heals this user once the server stores it and the members take
    /// it. Only against a copy that just reads, though: whoever made it holds
    /// this user's signature key, which never changes, and takes this user's
    /// leaf, leaving them out of the group, with an update of theirs the
    /// server stores first, this user's own then refused for its epoch, or,
    /// even once this user's is taken, with a resync from a GroupInfo of the
    /// epoch the group is in, see [`MlsClient::rejoin_group`], which members
    /// take wherever the server stored it with nobody departed, see
    /// [`CommitPolicy`].
    ///
    /// The DuckCount API stores it through
    /// `POST /groups/{uuid}/commits/update`, with nobody departed, as the one
    /// Commit of the epoch the group is in, and through
    /// `POST /groups/{uuid}/commits/replacement` when the creator's device
    /// replaces a Commit it refused and has nobody to remove with it. After a
    /// replacement that took back several Commits, the creator's device sends
    /// one update after another through the update route until the group is
    /// back at the epoch the API lists as its `catch_up_epoch`, the one the
    /// last Commit taken back made, the API counting none of them against the
    /// group's daily allowance: until then, a member whose device applied
    /// every Commit taken back cannot rejoin. What members sealed at the
    /// epochs the Commits taken back made is lost to everybody for good: the
    /// catch-up gives back the epoch numbers, not those keys. The messages route,
    /// `POST /groups/{uuid}/messages`, refuses an update. On both, see the
    /// module documentation on concurrent commits. The update route wakes
    /// nobody: the members take the update at their next sync, the creator's
    /// device among them, which, should it refuse it, replaces it only then,
    /// and the GroupInfos members exported for the epoch before, see
    /// [`rejoin_group_info`](Self::rejoin_group_info), which the server drops
    /// as it stores the update, are exported again for the new epoch at their
    /// next sync, a member rejoining meanwhile waiting for one. A creator's
    /// device on a build whose library refuses every member's update would
    /// replace it, removing this user: the DuckCount API releases the route
    /// only once every build it lets in takes them.
    ///
    /// Members holding to a commit policy, see
    /// [`process_incoming_message`](Self::process_incoming_message), take it
    /// from any member where the server stored it with nobody departed,
    /// holding their leaf to the signature key it had, and from the creator
    /// alone where it stored it with departed members, whose removal it would
    /// otherwise stand in for. A member who pinned another key for this user
    /// than their leaf holds refuses it with `MlsError::IdentityKeyMismatch`
    /// naming this user, as any Commit of theirs.
    ///
    /// In a channel, the peer takes it from either member, holding their leaf
    /// likewise, as they read the channel with
    /// [`process_channel_message`](Self::process_channel_message);
    /// [`read_application_message`](Self::read_application_message) refuses
    /// it. The host sends it to the peer as a direct message through
    /// `POST /messages`, which keeps one Commit for each channel and epoch:
    /// answered with a 409, the peer's update having taken that epoch first,
    /// the host clears this one and reads the peer's, see the module
    /// documentation on concurrent commits. The server answers a resend of
    /// the very Commit it stored as it answered the first, so the host keeps
    /// the Commit's bytes until it has the server's answer.
    ///
    /// [`WelcomeInspection::from_last_resort`]: crate::cryptography::mls::types::WelcomeInspection::from_last_resort
    /// [`MlsClient::rejoin_group`]: crate::cryptography::mls::client::MlsClient::rejoin_group
    ///
    /// # Returns
    ///
    /// * `Result<Vec<u8>, MlsError>` - The Commit to distribute.
    ///
    /// # Errors
    ///
    /// * `MlsError::GroupStateTooLarge` - If the group would grow past the most a
    ///   group may store, as a group frozen before stays, see
    ///   [`remove_members`](Self::remove_members).
    /// * `MlsError::UnauthorizedChange` - As on
    ///   [`remove_members`](Self::remove_members).
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If a Commit is already pending, or the
    ///   Commit cannot be built.
    /// * `MlsError::StorageFailed` - If the pending state cannot be stored.
    pub fn update(&self) -> Result<Vec<u8>, MlsError> {
        self.0.update()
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
        self.0.propose_self_remove()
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
    /// * `MlsError::ProtocolFailed` - If a departing member's proposal to
    ///   remove themselves is kept, which only a group processed without a
    ///   policy keeps, and must be committed first, with
    ///   [`update`](Self::update) say, or encryption fails.
    /// * `MlsError::StorageFailed` - If the advanced state cannot be stored.
    pub fn encrypt_application_message(&self, payload: Vec<u8>) -> Result<Vec<u8>, MlsError> {
        self.0.encrypt_application_message(payload)
    }

    /// Processes one message drained from the group's queue.
    ///
    /// An application message is read whichever member sent it. A Commit is
    /// applied whichever member sent it, and a departing member's proposal to
    /// remove themselves kept, unless `policy` says who may change the group:
    /// its creator, whose Commits are applied whatever they change, any member
    /// their update of their own leaf, where the server stored it with nobody
    /// departed, and any other member only to remove exactly the departed
    /// members the server stored the Commit with. Any other Commit is then
    /// refused, and so is every Proposal, the creator's own included. Every
    /// other Proposal is refused whatever `policy`, and so is a Commit
    /// carrying a ReInit, a pre-shared key, a change to the group context's
    /// extensions or an Update, proposals no client of lidory-crypto-core
    /// builds, before mls-rs checks anything it carries: a ReInit would leave
    /// the group refusing every Commit after it, the removal of whoever sent
    /// it included. A channel, whose members never change, is read with
    /// [`process_channel_message`](Self::process_channel_message) instead.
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
    /// creator's is refused, but for an update of their own leaf and nothing
    /// else, which changes nobody and heals its committer alone: only a
    /// member's own Commit replaces their leaf key, and one whose Commits were
    /// all refused would keep the key of their join, with which a copy of
    /// their state taken since reads every epoch after it.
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
    /// all, is refused otherwise, with an error that names nobody. A Commit
    /// taken holding its committer's leaf, a removal of the departed or
    /// anybody's update stored with nobody departed, is refused with this
    /// error too, by every member alike, if it adds anybody, or if its update
    /// path gives its committer a leaf other than theirs, a signature key of
    /// their own making or another member's name, before that leaf is checked
    /// against any pin: left to the pins, it would be refused one way by the
    /// members who have a key pinned for whoever it names, the creator among
    /// them for anybody they seated, and another way by the rest, and the
    /// creator, waiting on it, would never replace it. One keeping the leaf
    /// they had is refused by a member who pinned another key for them than
    /// that leaf holds, as `IdentityKeyMismatch` naming them, and taken by the
    /// rest.
    ///
    /// Whatever `policy`, a Commit mls-rs has taken that leaves the group's
    /// tree or group context past the bounds every member holds them to, or
    /// more than [`MAX_GROUP_MEMBERS`] members, and further past them than the
    /// group was, see [`tree_bounds`], is refused too, as `UnauthorizedChange`.
    /// A member growing their leaf past the bounds would leave nobody room to
    /// store the Commit removing them. A Commit removing this user is not held
    /// to the bounds. And a message longer than [`MAX_MESSAGE_LEN`] is refused
    /// before anything is decoded from it.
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
    ///   stored this message with, or `None` to apply any member's, and keep a
    ///   departing member's proposal to remove themselves.
    ///
    /// # Returns
    ///
    /// * `Result<ProcessedMessage, MlsError>` - What the message turned out to be.
    ///
    /// # Errors
    ///
    /// * `MlsError::UnauthorizedChange` - If `policy` is given and the message
    ///   is a Commit it does not allow, including one it takes holding its
    ///   committer's leaf (any member's but the creator's, and anybody's update
    ///   stored with nobody departed) that adds anybody or whose update path
    ///   does not keep the leaf they had, a Commit from outside the group
    ///   other than a member's resync of their own leaf, or a Proposal; or,
    ///   whatever `policy`, if it is a Commit carrying a ReInit, a pre-shared
    ///   key, a change to the group context's extensions or an Update, or
    ///   leaving the group's tree or group context past their bounds, or more
    ///   than [`MAX_GROUP_MEMBERS`] members, further than the group was,
    ///   unless it removes this user, or a Proposal other than a departing
    ///   member's one proposal to remove themselves. Nothing is stored.
    /// * `MlsError::InvalidMessage` - If the message is longer than
    ///   [`MAX_MESSAGE_LEN`], cannot be parsed, or was not encrypted to the
    ///   group, and is not a Commit from outside it where `policy` is given.
    /// * `MlsError::GroupStateTooLarge` - If what the message did would grow
    ///   the group past the most a group may store. While a Commit of this
    ///   user's is pending, this can be for the room the Commit takes, and the
    ///   message is then read once the Commit is applied or discarded: keep it
    ///   until then, see [`MlsError::GroupStateTooLarge`].
    /// * `MlsError::IdentityKeyMismatch` - If a member's signature key differs
    ///   from the one pinned for them: a member the Commit adds or updates,
    ///   from the creator if `policy` is given, but for their update stored
    ///   with nobody departed; or the committer of a Commit `policy` takes
    ///   holding their leaf, their update included, where this user pinned
    ///   another key for them than the one their leaf holds, naming them,
    ///   which members without that pin take. Nothing is stored. It is a
    ///   key-change alert: the group stays in this epoch until the user
    ///   verifies the key the group holds for that member, among
    ///   [`members`](Self::members) for a committer held to their leaf, read
    ///   from a GroupInfo otherwise, and the host pins it in place of the
    ///   key pinned, deletes the group and rejoins it, or leaves it, see
    ///   [`MlsClient::clear_identity_pin`].
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If the message belongs to another group, is
    ///   for an epoch too old to still be retained, or fails authentication,
    ///   or if it is a Commit whose committer's update path holds a signature
    ///   key other than the one their leaf had, from the creator if `policy`
    ///   is given, but for their update stored with nobody departed, and no
    ///   key is pinned for them, or a Commit from outside the group for an
    ///   epoch other than the one it is in, as a second one built from the
    ///   GroupInfo another was is, or a Commit, from within the group or
    ///   outside it, carrying a proposal of a type some member does not
    ///   support, as any custom one is, or a Commit for an epoch the group
    ///   has left: the creator's replacing one this device applied, after
    ///   which the host deletes the group and rejoins it from a GroupInfo of
    ///   the epoch it was at or a later one, see the module documentation on
    ///   concurrent commits.
    /// * `MlsError::StorageFailed` - If the resulting state cannot be stored.
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, or the map was rolled
    ///   back.
    pub fn process_incoming_message(
        &self,
        message: Vec<u8>,
        policy: Option<CommitPolicy>,
    ) -> Result<ProcessedMessage, MlsError> {
        self.0.process_incoming_message_with_rule(
            message,
            policy.map(|policy| Box::new(policy) as Box<dyn CommitRule>),
        )
    }

    /// Processes one message of a channel, a group shared with a single peer
    /// whose members never change, under lidory-crypto-core's
    /// `SelfUpdateOnly` rule.
    ///
    /// An application message is read as
    /// [`read_application_message`](Self::read_application_message) reads it.
    /// A Commit is taken only as the peer's update of their own leaf, see
    /// [`update`](Self::update), holding their leaf to the signature key it
    /// had: any other Commit, an addition or a removal above all, a resync
    /// from outside the channel, and every Proposal are refused before they
    /// change anything, so the channel holds the two members its join checked
    /// for good. Each member heals once their own update is taken, never by
    /// their peer's, and sends one from time to time, and right after joining
    /// from a last-resort key package, see
    /// [`WelcomeInspection::from_last_resort`]. Read with
    /// [`read_application_message`](Self::read_application_message) instead,
    /// a channel never leaves the epoch it was joined at, and never heals.
    ///
    /// The DuckCount API holds no group for a channel: an update goes to the
    /// peer as a direct message, through `POST /messages`, which keeps one
    /// Commit for each channel and epoch and answers a second with a 409
    /// naming the epoch. The member whose update the server stored applies it,
    /// see [`apply_pending_commit`](Self::apply_pending_commit); the one whose
    /// update it refused clears it, see
    /// [`clear_pending_commit`](Self::clear_pending_commit), and reads their
    /// peer's, which, taken, clears it all the same, see the module
    /// documentation on concurrent commits. A Commit taken changes nobody:
    /// the host goes on reading.
    ///
    /// Whatever else fails is refused as on
    /// [`process_incoming_message`](Self::process_incoming_message). A refused
    /// message stores nothing and leaves the channel as it was, a Commit of
    /// this user's still pending included.
    ///
    /// [`WelcomeInspection::from_last_resort`]: crate::cryptography::mls::types::WelcomeInspection::from_last_resort
    ///
    /// # Warning
    ///
    /// Messages must be processed in the order the server returned them. Out
    /// of order, the peer's update is refused and the channel left behind.
    ///
    /// # Arguments
    ///
    /// * `message` - The ciphertext the peer sent to the channel.
    ///
    /// # Returns
    ///
    /// * `Result<ProcessedMessage, MlsError>` - An `ApplicationMessage`, or a
    ///   `Commit` naming the peer, with the epoch the channel is in once it is
    ///   taken, and `removed_self` false; never a `Proposal` nor `Ignored`.
    ///
    /// # Errors
    ///
    /// * `MlsError::UnauthorizedChange` - If the message is a Commit other
    ///   than a member's update of their own leaf, an update whose update path
    ///   does not keep the leaf they had, a Commit from outside the channel,
    ///   or a Proposal; or a Commit carrying a ReInit, a pre-shared key, a
    ///   change to the group context's extensions or an Update, or leaving the
    ///   channel's tree or group context past their bounds. Nothing is stored.
    /// * `MlsError::InvalidMessage` - If the message is longer than
    ///   [`MAX_MESSAGE_LEN`], cannot be parsed, or was not encrypted to the
    ///   channel, and is not a Commit from outside it.
    /// * `MlsError::GroupStateTooLarge` - If what the message did would grow
    ///   the channel past the most a group may store, as on
    ///   [`process_incoming_message`](Self::process_incoming_message).
    /// * `MlsError::IdentityKeyMismatch` - If the message is the peer's update
    ///   and their leaf holds another key than the one this user pinned for
    ///   them, naming them. Nothing is stored. It is a key-change alert: the
    ///   channel stays in this epoch until the user verifies the key among
    ///   [`members`](Self::members), and the host pins it in place of the key
    ///   pinned, deletes the channel and makes another, or deletes it for
    ///   good, see [`MlsClient::clear_identity_pin`].
    /// * `MlsError::InvalidCredential` - If the sender's credential is
    ///   malformed.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If the message belongs to another group,
    ///   is for an epoch too old to still be retained, or fails
    ///   authentication, or is a Commit carrying a proposal of a type some
    ///   member does not support.
    /// * `MlsError::StorageFailed` - If the sender's pin cannot be read, or the
    ///   resulting state cannot be stored.
    /// * `MlsError::StorageIntegrityFailed` - If the pin map or the identity
    ///   record is missing or fails authentication, or the map was rolled
    ///   back.
    pub fn process_channel_message(&self, message: Vec<u8>) -> Result<ProcessedMessage, MlsError> {
        self.0
            .process_incoming_message_with_rule(message, Some(Box::new(SelfUpdateOnly)))
    }

    /// Reads one application message, refusing anything else before it can
    /// change the group.
    ///
    /// For a group whose members are settled once it is created or joined,
    /// and that is never to heal, see below. A member could otherwise commit
    /// somebody else in behind the roster [`MlsClient::join_group`] checked, or
    /// leave a Proposal pending, which stops the group sending until somebody
    /// commits it.
    ///
    /// It refuses every Commit, a peer's update of their own leaf included, so
    /// a group read only so never leaves the epoch it was joined at, and never
    /// heals: a copy of either member's state reads it for good, see
    /// [`update`](Self::update). A channel, shared with a single peer, is read
    /// with [`process_channel_message`](Self::process_channel_message)
    /// instead, which takes each member's update and refuses everything else
    /// this refuses.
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
    /// * `MlsError::InvalidMessage` - If the message is longer than
    ///   [`MAX_MESSAGE_LEN`], cannot be parsed, or is not an application
    ///   message encrypted to the group.
    /// * `MlsError::GroupStateTooLarge` - If reading the message would grow the
    ///   group past the most a group may store.
    /// * `MlsError::InvalidCredential` - If the sender's credential is malformed.
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If the message belongs to another group, is
    ///   for an epoch too old to still be retained, or fails authentication.
    /// * `MlsError::StorageFailed` - If the sender's pin cannot be read, or the
    ///   resulting state cannot be stored.
    /// * `MlsError::StorageIntegrityFailed` - If the pin map holding the
    ///   sender's pin, or the identity record, is missing or fails
    ///   authentication, or the map was rolled back.
    pub fn read_application_message(
        &self,
        message: Vec<u8>,
    ) -> Result<ApplicationMessage, MlsError> {
        self.0.read_application_message(message)
    }

    /// Applies the pending Commit, after the server accepted it.
    ///
    /// # Errors
    ///
    /// * `MlsError::LockPoisoned` - If a previous MLS call panicked.
    /// * `MlsError::ProtocolFailed` - If no Commit is pending.
    /// * `MlsError::StorageFailed` - If the new state cannot be stored.
    pub fn apply_pending_commit(&self) -> Result<(), MlsError> {
        self.0.apply_pending_commit()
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
        self.0.clear_pending_commit()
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
