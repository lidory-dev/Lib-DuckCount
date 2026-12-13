//! DuckCount's own values crossing the uniffi boundary, beside the shared
//! ones of [`types`](lidory_crypto_core::mls::types).

use lidory_crypto_core::mls::types::PinnedIdentity;

/// What a Welcome says, read without joining the group it is for, see
/// [`MlsClient::inspect_welcome`].
///
/// [`MlsClient::inspect_welcome`]: crate::cryptography::mls::client::MlsClient::inspect_welcome
#[derive(uniffi::Record, Debug)]
pub struct WelcomeInspection {
    /// UUID of the member whose Commit added this user, as the group's tree
    /// names them: the one who wrote the Welcome and signed what it carries,
    /// the payload included. For a group just created, its creator.
    pub committer_user_uuid: String,
    /// The UUIDs of every member other than this user, sorted, as the tree
    /// the Welcome carries names them: who was in the group at the epoch the
    /// Welcome opens, signed by its committer. Somebody who has left since,
    /// with nobody committing their removal yet, is still among them.
    pub member_uuids: Vec<String>,
    /// What the committer handed the members the Welcome adds, see
    /// [`MlsClient::create_group`], or `None` when they handed nothing.
    ///
    /// It is encrypted under a secret of the epoch the Welcome opens, so the
    /// members it adds can read it, and so can those already in the group at
    /// that epoch, who have the secret from the Commit: for a group just
    /// created, only its creator. Nobody but the committer can have written
    /// it, but it is their word like the rest of the Welcome: the host checks
    /// it is what it expects.
    ///
    /// [`MlsClient::create_group`]: crate::cryptography::mls::client::MlsClient::create_group
    pub welcome_payload: Option<Vec<u8>>,
    /// The MLS id of the group, the one derived for the UUID the host
    /// expects, or for the nonce a channel's Welcome carries, which the
    /// Welcome was checked to be for: what a join stores the group under.
    ///
    /// For a join that fails once it has stored the group, see
    /// [`MlsClient::join_group`]: the host loads the group with it, and pins
    /// its members from there.
    ///
    /// [`MlsClient::join_group`]: crate::cryptography::mls::client::MlsClient::join_group
    pub mls_group_id: Vec<u8>,
    /// Whether the Welcome is sealed to this user's last-resort key package,
    /// which outlives the join: until it is pruned, a copy of this device's
    /// store and of the secret it is sealed under reads the group from the
    /// join to this user's own first Commit in it, others' Commits healing
    /// nothing.
    ///
    /// In a group the DuckCount API holds, a DuckCount host sends
    /// [`MlsGroup::update`] once joined, which its members take from any
    /// member where the server stored it with nobody departed, as
    /// `POST /groups/{uuid}/commits/update` does, see [`CommitPolicy`]. In a
    /// channel, it sends one too, as a direct message to the peer through
    /// `POST /messages`, which keeps one Commit for each channel and epoch,
    /// and the peer takes it, reading the channel with
    /// [`MlsGroup::process_channel_message`]:
    /// [`MlsGroup::read_application_message`] refuses every Commit.
    /// Short of a Commit of this user's own the server stores, that update or
    /// a removal of the departed, only the key package's retirement bounds the
    /// exposure, see [`MlsClient::generate_key_packages`]. The join says it
    /// again, in [`GroupJoin::from_last_resort`], unless it fails once the
    /// group is stored.
    ///
    /// [`MlsGroup::update`]: crate::cryptography::mls::group::MlsGroup::update
    /// [`MlsGroup::process_channel_message`]: crate::cryptography::mls::group::MlsGroup::process_channel_message
    /// [`MlsGroup::read_application_message`]: crate::cryptography::mls::group::MlsGroup::read_application_message
    /// [`MlsClient::generate_key_packages`]: crate::cryptography::mls::client::MlsClient::generate_key_packages
    /// [`GroupJoin::from_last_resort`]: lidory_crypto_core::mls::types::GroupJoin::from_last_resort
    pub from_last_resort: bool,
}

/// What [`MlsClient::check_pin_copy`] found, comparing the copy of every pin
/// the host keeps with the pins the store holds, and did about it.
///
/// [`MlsClient::check_pin_copy`]: crate::cryptography::mls::client::MlsClient::check_pin_copy
#[derive(uniffi::Record, Debug, PartialEq, Eq)]
pub struct PinCopyCheck {
    /// The users the store had lost the pin of, pinned again to the key the
    /// copy holds for them: after a log-out, everybody in the copy.
    pub restored_user_uuids: Vec<String>,
    /// The users the store holds another key for than the copy does, a key
    /// the host never cleared for them. Their pin is left as it is, and the
    /// host warns the user about each of them, as about a changed key.
    pub mismatched_user_uuids: Vec<String>,
    /// The users whose pin held a key the host cleared for them, which a
    /// store rolled back brought back: it is cleared again, and where the
    /// copy holds a key for them, that key is pinned instead.
    pub cleared_again_user_uuids: Vec<String>,
    /// Pins the store holds and the copy lacks, other than cleared keys: a
    /// call whose identity record failed to be written once its pins were
    /// leaves them. The host adds each to its copy, as it adds a user pinned
    /// just now.
    pub uncopied_pins: Vec<PinnedIdentity>,
}

/// Whose Commits a member of a group the DuckCount API holds applies, given
/// for each message it processes, see
/// [`process_incoming_message`](crate::cryptography::mls::group::MlsGroup::process_incoming_message).
#[derive(uniffi::Record, Clone, Debug)]
pub struct CommitPolicy {
    /// UUID of the group's creator, whose Commits are applied whatever they
    /// change.
    pub creator_uuid: String,
    /// UUIDs of the members the DuckCount API stored the message being
    /// processed with, its `departed_member_uuids`: for a Commit stored
    /// through `DELETE /groups/{uuid}/departed`, the members the server
    /// checked had left the group, or deleted their account, as it stored
    /// it, and nobody for any other message. Any other member's Commit is
    /// applied only if it removes exactly these members, all of them and
    /// nobody else; the order they are named in does not matter, nor a member
    /// named twice. A member's update of their own leaf, a Commit of nothing
    /// else, is applied from any member, holding the signature key their leaf
    /// had, only if this names nobody, as it does for the Commit
    /// `POST /groups/{uuid}/commits/update` stores; named with departed
    /// members, it is applied from the creator alone. A member's resync of
    /// their own leaf, the Commit from outside the group they rejoin with
    /// after a log-out, is applied only if this names nobody, as it does for
    /// the Commit `POST /groups/{uuid}/commits/rejoin` stores.
    ///
    /// It is the server's list for that one message, never this device's own
    /// view of who has departed, so that every member decides alike about
    /// every Commit, and one they all refuse is replaced by the creator.
    pub departed_uuids: Vec<String>,
}
