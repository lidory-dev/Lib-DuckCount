//! Whose Commits a group takes, decided by the product for each message it
//! processes, see
//! [`process_incoming_message_with_rule`](crate::cryptography::mls::group::MlsGroup::process_incoming_message_with_rule).

pub use mls_rs::group::{Member, Roster};
pub use mls_rs::mls_rules::ProposalBundle;

use lidory_crypto_core::signatures::error::MlsError;

/// What a [`CommitRule`] makes of a Commit a member sends from within the
/// group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberCommitVerdict {
    /// The Commit is refused as an unauthorized change.
    Refused,
    /// The Commit is taken as it is.
    Allowed,
    /// The Commit is taken, and the leaf its update path gives its committer
    /// has to be the one they had: naming them, under the signature key their
    /// leaf held, see `check_member_committer_leaf` in `config.rs`.
    AllowedHoldingLeaf,
}

/// Whose Commits a group takes, held for the one message being processed.
///
/// mls-rs asks it once it has authenticated a Commit, and before it checks
/// anything the Commit carries, see `filter_proposals` in `config.rs`. Every
/// member has to decide alike on every Commit, or the group forks: a rule
/// decides on what the Commit and the group hold, and on what the host passes
/// with the message, never on what one device alone knows.
pub trait CommitRule: 'static {
    /// What becomes of the Commit `committer` sends from within a group whose
    /// members are `roster`, as they were before the Commit, committing
    /// `proposals`.
    ///
    /// # Errors
    ///
    /// An error refuses the Commit with it. It is this library's
    /// [`MlsError`], the one error mls-rs hands back as it is.
    fn judge_member_commit(
        &self,
        committer: &Member,
        roster: &Roster,
        proposals: &ProposalBundle,
    ) -> Result<MemberCommitVerdict, MlsError>;

    /// Whether a member's resync of their own leaf, the one Commit from
    /// outside the group ever taken, may be taken with this message at all.
    /// What it holds is checked besides, see `allows_rejoin` in `config.rs`.
    fn allows_resync(&self) -> bool;
}
