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
