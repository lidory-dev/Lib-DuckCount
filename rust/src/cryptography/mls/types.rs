//! DuckCount's own values crossing the uniffi boundary, beside the shared
//! ones of [`types`](lidory_crypto_core::mls::types).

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
    /// A DuckCount host sends no Commit for it. In a group the DuckCount API
    /// holds, the one a user joins is never one they created, and its members
    /// refuse an update from anybody but its creator, see
    /// [`MlsGroup::update`]; a channel is read with
    /// [`MlsGroup::read_application_message`], which refuses every Commit.
    /// Short of a Commit of this user's own, such as a removal of the
    /// departed, only the key package's retirement bounds the exposure, see
    /// [`MlsClient::generate_key_packages`]. The join says it again, in
    /// [`GroupJoin::from_last_resort`], unless it fails once the group is
    /// stored.
    ///
    /// [`MlsGroup::update`]: crate::cryptography::mls::group::MlsGroup::update
    /// [`MlsGroup::read_application_message`]: crate::cryptography::mls::group::MlsGroup::read_application_message
    /// [`MlsClient::generate_key_packages`]: crate::cryptography::mls::client::MlsClient::generate_key_packages
    /// [`GroupJoin::from_last_resort`]: lidory_crypto_core::mls::types::GroupJoin::from_last_resort
    pub from_last_resort: bool,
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
    /// named twice. A member's resync of their own leaf, the Commit from
    /// outside the group they rejoin with after a log-out, is applied only if
    /// this names nobody, as it does for the Commit
    /// `POST /groups/{uuid}/commits/rejoin` stores.
    ///
    /// It is the server's list for that one message, never this device's own
    /// view of who has departed, so that every member decides alike about
    /// every Commit, and one they all refuse is replaced by the creator.
    pub departed_uuids: Vec<String>,
}
