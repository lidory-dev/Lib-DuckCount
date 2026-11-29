//! DuckCount's commit rule: whose Commits a member of a group the DuckCount
//! API holds applies, see [`CommitPolicy`].

use std::collections::HashSet;

use lidory_crypto_core::mls::{
    commit_rule::{CommitRule, Member, MemberCommitVerdict, ProposalBundle, Roster},
    identity::credential::user_uuid_from,
};
use lidory_crypto_core::signatures::error::MlsError;

use crate::cryptography::mls::types::CommitPolicy;

impl CommitRule for CommitPolicy {
    /// Refuses a Commit `allows` does not, and holds the leaf of any
    /// committer but the creator to the one they had.
    ///
    /// # Errors
    ///
    /// * `MlsError::InvalidCredential` - If the committer's credential is
    ///   malformed.
    fn judge_member_commit(
        &self,
        committer: &Member,
        roster: &Roster,
        proposals: &ProposalBundle,
    ) -> Result<MemberCommitVerdict, MlsError> {
        if !allows(self, committer, roster, proposals)? {
            return Ok(MemberCommitVerdict::Refused);
        }

        let committer_uuid = user_uuid_from(&committer.signing_identity.credential)?;

        Ok(if committer_uuid != self.creator_uuid {
            MemberCommitVerdict::AllowedHoldingLeaf
        } else {
            MemberCommitVerdict::Allowed
        })
    }

    /// Takes no resync stored with departed members, which no resync removes:
    /// the server names them only with a removal of the departed committed by
    /// a member, see `allows`.
    fn allows_resync(&self) -> bool {
        self.departed_uuids.is_empty()
    }
}

/// Whether `policy` lets `committer` commit `proposals` to a group whose
/// members are `roster`, as they were before the Commit.
///
/// The creator commits whatever they change. Anybody else commits only the
/// removal of the members `policy` names as departed, and of all of them:
/// Remove proposals and nothing else, at least one, the leaves they remove
/// held by exactly those members. That is what lets a departed member be cut
/// off while the creator's phone is offline, and nothing more: no other
/// member adds anybody, removes anybody still in the group, or changes what
/// the group context holds. A Commit removing nobody is refused too: every
/// Commit takes the one epoch the DuckCount API stores a Commit for, which
/// the creator's next change would otherwise have, and a member removing
/// nobody has no reason to.
///
/// The members named are the ones the DuckCount API stored the Commit with,
/// once it had checked they had departed, and which it counts as removed by
/// it from then on. A Commit removing only some of them would leave in the
/// tree the leaf of a member the server no longer lists as departed, which
/// nobody could then remove, so it is refused as one removing somebody else
/// is. The server names nobody with any other message, so a Commit it stored
/// any other way is refused whatever it removes. Each user holds one leaf, so
/// comparing the users removed compares the leaves; the order they are named
/// in does not matter, nor a user named twice.
///
/// The update path every Commit carries gives its committer a new leaf, which
/// has to name them and hold the signature key their leaf had, see
/// [`check_member_committer_leaf`](crate::cryptography::mls::config::check_member_committer_leaf).
///
/// # Errors
///
/// * `MlsError::InvalidCredential` - If the committer's credential is
///   malformed.
fn allows(
    policy: &CommitPolicy,
    committer: &Member,
    roster: &Roster,
    proposals: &ProposalBundle,
) -> Result<bool, MlsError> {
    if user_uuid_from(&committer.signing_identity.credential)? == policy.creator_uuid {
        return Ok(true);
    }

    let removals = proposals.remove_proposals();

    if removals.is_empty() || removals.len() != proposals.length() {
        return Ok(false);
    }

    // A leaf nobody holds, which mls-rs refuses once it gets to the removal,
    // is held by nobody departed either: refused here, it is refused as
    // anything else this committer may not commit is.
    let removed = removals
        .iter()
        .map(|removal| {
            roster
                .member_with_index(removal.proposal.to_remove())
                .ok()
                .and_then(|member| user_uuid_from(&member.signing_identity.credential).ok())
        })
        .collect::<Option<HashSet<_>>>();

    let departed = policy
        .departed_uuids
        .iter()
        .cloned()
        .collect::<HashSet<_>>();

    Ok(removed.is_some_and(|removed| removed == departed))
}
