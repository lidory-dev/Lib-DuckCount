#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    use argon2::{Algorithm, Argon2, Params, Version};
    use lidory_crypto_core::hashing::group_id;
    use lidory_crypto_core::mls::MlsProfile;
    use lidory_crypto_core::mls::config::mls_rules;
    use lidory_crypto_core::mls::storage::group_state::GroupStateLimits;
    use lidory_crypto_core::mls::storage::sealed_record::SealingKey;
    use lidory_crypto_core::mls::storage::{MlsNamespace, MlsStore, MlsStoreError};
    use lidory_crypto_core::mls::types::{
        GroupInfoContents, GroupRejoin, InviteeKeyPackage, MemberInfo, PinnedIdentity,
        ProcessedMessage, VouchedMember,
    };
    use lidory_crypto_core::signatures::error::MlsError;
    use lidory_crypto_core::signatures::fingerprint::{fingerprint, safety_number};
    use lidory_crypto_core::signatures::sign_content::{self, labelled};
    use lidory_crypto_core::signatures::suite::{CIPHER_SUITE, crypto_provider};
    use mls_rs::client_builder::MlsConfig;
    use mls_rs::extension::ExtensionType;
    use mls_rs::extension::built_in::RatchetTreeExt;
    use mls_rs::group::ContentType;
    use mls_rs::identity::SigningIdentity;
    use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
    use mls_rs::storage_provider::in_memory::InMemoryGroupStateStorage;
    use mls_rs::time::MlsTime;
    use mls_rs::{
        CipherSuiteProvider, Client, CryptoProvider, Extension, ExtensionList, Group, MlsMessage,
    };
    use mls_rs_core::crypto::SignatureSecretKey;
    use mls_rs_core::group::{EpochRecord, GroupState, GroupStateStorage};
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use crate::cryptography::mls::client::MlsClient;
    use crate::cryptography::mls::group::MlsGroup;
    use crate::cryptography::mls::group_expense::{
        self, GroupExpenseBeneficiary, GroupExpenseDeletion, GroupExpenseVersion,
        verify_group_expense, verify_group_expense_deletion,
    };
    use crate::cryptography::mls::group_id::{CHANNEL_NONCE_EXTENSION, DUCKCOUNT_GROUP_IDS};
    use crate::cryptography::mls::group_information::{
        self, GroupInformation, verify_group_information,
    };
    use crate::cryptography::mls::identity::fingerprint::FINGERPRINT_DOMAIN;
    use crate::cryptography::mls::invitation::{
        WELCOME_PAYLOAD_EXTENSION, welcome_payload, welcome_payload_extensions,
    };
    use crate::cryptography::mls::one_time_expense::{
        self, OneTimeExpenseBeneficiary, OneTimeExpenseManifest, OneTimeExpenseSettledMark,
        SealedValue, verify_one_time_expense, verify_one_time_expense_settled_mark,
    };
    use crate::cryptography::mls::types::{CommitPolicy, PinCopyCheck};
    use crate::cryptography::mls::{DUCKCOUNT_MLS, MAX_GROUP_MEMBERS, max_group_members};
    use crate::cryptography::tests::{from_hex, to_hex};

    const SECRET: &[u8] = b"&eHml-C_AFyWdylXLd50";

    /// What a group may store under DuckCount's profile.
    const LIMITS: GroupStateLimits = DUCKCOUNT_MLS.group_state_limits;

    /// Stored records, keyed by namespace tag and key.
    type Records = HashMap<(u8, Vec<u8>), Vec<u8>>;

    /// An [`MlsStore`] kept in memory, standing in for the host's database.
    ///
    /// Records are held exactly as the library hands them over, so the storage
    /// adapters (sealing included) are exercised for real rather than mocked.
    #[derive(Default)]
    struct TestStore {
        records: Mutex<Records>,
    }

    impl TestStore {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        /// How many records `namespace` holds.
        fn count(&self, namespace: MlsNamespace) -> usize {
            self.keys(namespace).unwrap().len()
        }

        /// Everything stored, for checking that an operation stored nothing.
        fn records(&self) -> Records {
            self.records.lock().unwrap().clone()
        }

        /// A store holding a copy of everything this one holds now, as
        /// somebody copying the host's database would.
        fn copy(&self) -> Arc<Self> {
            Arc::new(Self {
                records: Mutex::new(self.records()),
            })
        }
    }

    impl MlsStore for TestStore {
        fn get(
            &self,
            namespace: MlsNamespace,
            key: Vec<u8>,
        ) -> Result<Option<Vec<u8>>, MlsStoreError> {
            Ok(self
                .records
                .lock()
                .unwrap()
                .get(&(namespace.tag(), key))
                .cloned())
        }

        fn put(
            &self,
            namespace: MlsNamespace,
            key: Vec<u8>,
            value: Vec<u8>,
        ) -> Result<(), MlsStoreError> {
            self.records
                .lock()
                .unwrap()
                .insert((namespace.tag(), key), value);

            Ok(())
        }

        fn delete(&self, namespace: MlsNamespace, key: Vec<u8>) -> Result<(), MlsStoreError> {
            self.records.lock().unwrap().remove(&(namespace.tag(), key));

            Ok(())
        }

        fn keys(&self, namespace: MlsNamespace) -> Result<Vec<Vec<u8>>, MlsStoreError> {
            Ok(self
                .records
                .lock()
                .unwrap()
                .keys()
                .filter(|(tag, _)| *tag == namespace.tag())
                .map(|(_, key)| key.clone())
                .collect())
        }
    }

    /// One user with their own client and storage.
    struct TestUser {
        uuid: String,
        store: Arc<TestStore>,
        client: MlsClient,
    }

    impl TestUser {
        fn new() -> Self {
            let uuid = Uuid::new_v4().to_string();
            let store = TestStore::new();

            let client = MlsClient::new(uuid.clone(), SECRET.to_vec(), store.clone()).unwrap();

            TestUser {
                uuid,
                store,
                client,
            }
        }

        /// Produces a freshly published key package, as the server would hand
        /// one out to a peer.
        fn invitation(&self) -> InviteeKeyPackage {
            let bundle = self.client.generate_key_packages(1).unwrap();

            InviteeKeyPackage {
                user_uuid: self.uuid.clone(),
                key_package: bundle.one_time_key_packages[0].clone(),
            }
        }
    }

    /// Applies a commit that the (imaginary) server accepted.
    fn accept(group: &MlsGroup) {
        group.apply_pending_commit().unwrap();
    }

    /// A copy of `user`'s store taken now, opened with the secret their
    /// client is: what somebody holding both reads of a group, as `user` does.
    fn copy_of(user: &TestUser) -> TestUser {
        let store = user.store.copy();
        let client = MlsClient::new(user.uuid.clone(), SECRET.to_vec(), store.clone()).unwrap();

        TestUser {
            uuid: user.uuid.clone(),
            store,
            client,
        }
    }

    /// The UUID of a group the DuckCount API holds, nobody's yet.
    fn new_group_uuid() -> String {
        Uuid::new_v4().to_string()
    }

    /// Creates a group owned by `creator` and joins every invitee to it, as a
    /// group the DuckCount API holds.
    ///
    /// Returns the creator's group followed by each invitee's, in order.
    fn establish_group(creator: &TestUser, invitees: &[&TestUser]) -> Vec<Arc<MlsGroup>> {
        establish_group_as(&new_group_uuid(), creator, invitees)
    }

    /// [`establish_group`], as the group the DuckCount API holds under
    /// `group_uuid`.
    fn establish_group_as(
        group_uuid: &str,
        creator: &TestUser,
        invitees: &[&TestUser],
    ) -> Vec<Arc<MlsGroup>> {
        let creation = creator
            .client
            .create_group(
                Some(group_uuid.to_string()),
                invitees.iter().map(|user| user.invitation()).collect(),
                None,
            )
            .unwrap();

        let mut groups = vec![
            creator
                .client
                .load_group(creation.mls_group_id.clone())
                .unwrap(),
        ];

        let welcome = creation.welcome;

        for user in invitees {
            let others = std::iter::once(creator)
                .chain(invitees.iter().copied())
                .filter(|other| other.uuid != user.uuid)
                .collect::<Vec<_>>();

            let joined = user
                .client
                .join_group(
                    welcome.clone(),
                    Some(group_uuid.to_string()),
                    uuids(&others),
                    true,
                )
                .unwrap();

            groups.push(user.client.load_group(joined.mls_group_id).unwrap());
        }

        groups
    }

    /// The commit policy of a group `creator` created, which nobody has
    /// departed.
    fn created_by(creator: &TestUser) -> Option<CommitPolicy> {
        commit_policy(&creator.uuid, &[])
    }

    /// The commit policy of a group `creator_uuid` created, which
    /// `departed_uuids` have departed.
    fn commit_policy(creator_uuid: &str, departed_uuids: &[&str]) -> Option<CommitPolicy> {
        Some(CommitPolicy {
            creator_uuid: creator_uuid.to_string(),
            departed_uuids: departed_uuids.iter().map(ToString::to_string).collect(),
        })
    }

    /// The UUIDs of `users`, as a joiner names the members they expect.
    fn uuids(users: &[&TestUser]) -> Vec<String> {
        users.iter().map(|user| user.uuid.clone()).collect()
    }

    fn member_uuids(group: &MlsGroup) -> Vec<String> {
        let mut uuids = group
            .members()
            .unwrap()
            .into_iter()
            .map(|member| member.user_uuid)
            .collect::<Vec<_>>();

        uuids.sort();
        uuids
    }

    #[test]
    fn test_members_holding_to_the_commit_policy_follow_the_creators_removals_and_additions() {
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();
        let dave = TestUser::new();

        let group_uuid = new_group_uuid();
        let groups = establish_group_as(&group_uuid, &alice, &[&bob, &carol]);
        let (alice_group, bob_group, carol_group) = (&groups[0], &groups[1], &groups[2]);

        let policy = created_by(&alice);

        let removal = alice_group
            .remove_members(vec![carol.uuid.clone()])
            .unwrap();

        for (group, removed) in [(carol_group, true), (bob_group, false)] {
            assert!(matches!(
                group
                    .process_incoming_message(removal.clone(), policy.clone())
                    .unwrap(),
                ProcessedMessage::Commit { removed_self, .. } if removed_self == removed
            ));
        }

        accept(alice_group);

        let addition = alice_group
            .add_members(vec![dave.invitation()], None)
            .unwrap();

        assert!(matches!(
            bob_group
                .process_incoming_message(addition.commit, policy.clone())
                .unwrap(),
            ProcessedMessage::Commit {
                removed_self: false,
                ..
            }
        ));

        accept(alice_group);

        let dave_group_id = dave
            .client
            .join_group(
                addition.welcome,
                Some(group_uuid),
                uuids(&[&alice, &bob]),
                true,
            )
            .unwrap();
        let dave_group = dave.client.load_group(dave_group_id.mls_group_id).unwrap();

        let mut expected = uuids(&[&alice, &bob, &dave]);
        expected.sort();

        assert_eq!(member_uuids(alice_group), expected);
        assert_eq!(member_uuids(bob_group), expected);
        assert_eq!(member_uuids(&dave_group), expected);

        // Whoever sends to the group, it is read as before.
        let message = dave_group
            .encrypt_application_message(b"hello".to_vec())
            .unwrap();

        for group in [alice_group, bob_group] {
            assert!(matches!(
                group
                    .process_incoming_message(message.clone(), policy.clone())
                    .unwrap(),
                ProcessedMessage::ApplicationMessage { sender_user_uuid, .. }
                    if sender_user_uuid == dave.uuid
            ));
        }
    }

    /// Whether `reader`, holding to `policy`, reads the application message
    /// `sender` sends now.
    fn reads(sender: &MlsGroup, reader: &MlsGroup, policy: Option<CommitPolicy>) -> bool {
        let message = sender
            .encrypt_application_message(b"read on".to_vec())
            .unwrap();

        reader
            .process_incoming_message(message, policy)
            .is_ok_and(|processed| {
                matches!(processed, ProcessedMessage::ApplicationMessage { payload, .. }
                    if payload == b"read on")
            })
    }

    #[test]
    fn test_members_holding_to_the_commit_policy_apply_any_members_update() {
        // Each member in turn updates their own leaf, Alice, the creator, as
        // anybody else, and the server stores each update with nobody
        // departed. A copy of Bob's state follows the group through Alice's
        // update, and reads nothing once his own is taken.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_uuid = new_group_uuid();
        let groups = establish_group_as(&group_uuid, &alice, &[&bob, &carol]);

        let copy = copy_of(&bob);
        let copy_group = copy
            .client
            .load_group(groups[1].mls_group_id().unwrap())
            .unwrap();

        let mut expected = uuids(&[&alice, &bob, &carol]);
        expected.sort();

        for (committer, index) in [(&alice, 0), (&bob, 1), (&carol, 2)] {
            let committer_group = &groups[index];
            let epoch = committer_group.epoch().unwrap();

            let update = committer_group.update().unwrap();
            let next_key = committer_group
                .content_key_after_pending_commit(group_uuid.clone())
                .unwrap();

            for (_, group) in groups.iter().enumerate().filter(|(i, _)| *i != index) {
                assert!(matches!(
                    group
                        .process_incoming_message(update.clone(), created_by(&alice))
                        .unwrap(),
                    ProcessedMessage::Commit { committer_user_uuid, removed_self: false, .. }
                        if committer_user_uuid == Some(committer.uuid.clone())
                ));
            }

            accept(committer_group);

            // One epoch further, under a key every member derives, and nobody
            // added or removed.
            for group in &groups {
                assert_eq!(group.epoch().unwrap(), epoch + 1);
                assert_eq!(group.content_key(group_uuid.clone()).unwrap(), next_key);
                assert_eq!(member_uuids(group), expected);
            }

            if committer.uuid == alice.uuid {
                copy_group
                    .process_incoming_message(update, created_by(&alice))
                    .unwrap();

                assert!(reads(&groups[0], &copy_group, created_by(&alice)));
            } else if committer.uuid == bob.uuid {
                assert!(
                    copy_group
                        .process_incoming_message(update, created_by(&alice))
                        .is_err()
                );
                assert!(!reads(&groups[0], &copy_group, created_by(&alice)));
            }
        }

        assert!(reads(&groups[0], &groups[1], created_by(&alice)));
    }

    #[test]
    fn test_a_members_update_is_refused_by_whoever_pinned_another_key_for_them() {
        // Alice, the creator, pinned another key for Bob than his leaf holds,
        // and refuses his update, naming him, which Carol takes.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let groups = establish_group(&alice, &[&bob, &carol]);
        let (alice_group, bob_group, carol_group) = (&groups[0], &groups[1], &groups[2]);

        alice.client.clear_identity_pin(bob.uuid.clone()).unwrap();
        alice
            .client
            .pin_identity(
                bob.uuid.clone(),
                TestUser::new().client.signature_public_key(),
            )
            .unwrap();

        let epoch = alice_group.epoch().unwrap();
        let update = bob_group.update().unwrap();
        let before = alice.store.records();

        assert!(matches!(
            alice_group
                .process_incoming_message(update.clone(), created_by(&alice))
                .unwrap_err(),
            MlsError::IdentityKeyMismatch(uuid) if uuid == bob.uuid
        ));
        assert_eq!(alice.store.records(), before);
        assert_eq!(alice_group.epoch().unwrap(), epoch);

        assert!(matches!(
            carol_group
                .process_incoming_message(update, created_by(&alice))
                .unwrap(),
            ProcessedMessage::Commit { committer_user_uuid, .. }
                if committer_user_uuid == Some(bob.uuid.clone())
        ));
    }

    #[test]
    fn test_a_member_who_took_a_commit_the_creator_replaced_rejoins() {
        // Alice, the creator, pinned another key for Bob, and refuses his
        // update, which Carol takes. Alice replaces it with his removal, for
        // the epoch she is in, which Carol, past it, refuses: she deletes the
        // group and rejoins it.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_uuid = new_group_uuid();
        let groups = establish_group_as(&group_uuid, &alice, &[&bob, &carol]);
        let (alice_group, bob_group, carol_group) = (&groups[0], &groups[1], &groups[2]);

        alice.client.clear_identity_pin(bob.uuid.clone()).unwrap();
        alice
            .client
            .pin_identity(
                bob.uuid.clone(),
                TestUser::new().client.signature_public_key(),
            )
            .unwrap();

        let epoch = alice_group.epoch().unwrap();
        let update = bob_group.update().unwrap();
        accept(bob_group);

        assert!(matches!(
            alice_group
                .process_incoming_message(update.clone(), created_by(&alice))
                .unwrap_err(),
            MlsError::IdentityKeyMismatch(uuid) if uuid == bob.uuid
        ));
        carol_group
            .process_incoming_message(update, created_by(&alice))
            .unwrap();

        let removal = alice_group.remove_members(vec![bob.uuid.clone()]).unwrap();
        assert_eq!(
            MlsMessage::from_bytes(&removal).unwrap().epoch(),
            Some(epoch)
        );
        accept(alice_group);

        let before = carol.store.records();
        assert!(matches!(
            carol_group
                .process_incoming_message(removal, created_by(&alice))
                .unwrap_err(),
            MlsError::ProtocolFailed(_)
        ));
        assert_eq!(carol.store.records(), before);

        // Carol's group is at the epoch the server counts, under keys Bob
        // holds and Alice's group is not.
        assert_eq!(carol_group.epoch().unwrap(), alice_group.epoch().unwrap());
        assert_eq!(
            carol_group.content_key(group_uuid.clone()).unwrap(),
            bob_group.content_key(group_uuid.clone()).unwrap()
        );
        assert_ne!(
            carol_group.content_key(group_uuid.clone()).unwrap(),
            alice_group.content_key(group_uuid.clone()).unwrap()
        );

        carol
            .client
            .delete_group(carol_group.mls_group_id().unwrap())
            .unwrap();

        let rejoin = carol
            .client
            .rejoin_group(
                alice_group.rejoin_group_info().unwrap(),
                group_uuid.clone(),
                epoch + 1,
                epoch + 1,
                uuids(&[&alice]),
                Vec::new(),
                Vec::new(),
            )
            .unwrap();

        assert!(matches!(
            alice_group
                .process_incoming_message(rejoin.commit, created_by(&alice))
                .unwrap(),
            ProcessedMessage::Commit { committer_user_uuid, .. }
                if committer_user_uuid == Some(carol.uuid.clone())
        ));

        let carol_group = carol.client.load_group(rejoin.mls_group_id).unwrap();
        assert_eq!(
            carol_group.content_key(group_uuid.clone()).unwrap(),
            alice_group.content_key(group_uuid).unwrap()
        );
    }

    #[test]
    fn test_a_member_who_took_two_commits_the_creator_replaced_rejoins_once_the_group_is_back() {
        // As above, but Carol commits an update of her own on top of Bob's
        // before Alice replaces his: Alice's Commit takes the group one epoch
        // past the one it is for, below the floor Carol keeps, and Carol
        // rejoins only once an update of Alice's brings it back there.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_uuid = new_group_uuid();
        let groups = establish_group_as(&group_uuid, &alice, &[&bob, &carol]);
        let (alice_group, bob_group, carol_group) = (&groups[0], &groups[1], &groups[2]);

        alice.client.clear_identity_pin(bob.uuid.clone()).unwrap();
        alice
            .client
            .pin_identity(
                bob.uuid.clone(),
                TestUser::new().client.signature_public_key(),
            )
            .unwrap();

        let epoch = alice_group.epoch().unwrap();
        let bob_update = bob_group.update().unwrap();
        accept(bob_group);

        assert!(matches!(
            alice_group
                .process_incoming_message(bob_update.clone(), created_by(&alice))
                .unwrap_err(),
            MlsError::IdentityKeyMismatch(uuid) if uuid == bob.uuid
        ));
        carol_group
            .process_incoming_message(bob_update, created_by(&alice))
            .unwrap();

        let carol_update = carol_group.update().unwrap();
        accept(carol_group);
        bob_group
            .process_incoming_message(carol_update, created_by(&alice))
            .unwrap();

        assert_eq!(carol_group.epoch().unwrap(), epoch + 2);

        let removal = alice_group.remove_members(vec![bob.uuid.clone()]).unwrap();
        accept(alice_group);

        assert_eq!(alice_group.epoch().unwrap(), epoch + 1);
        assert!(matches!(
            carol_group
                .process_incoming_message(removal, created_by(&alice))
                .unwrap_err(),
            MlsError::ProtocolFailed(_)
        ));

        carol
            .client
            .delete_group(carol_group.mls_group_id().unwrap())
            .unwrap();

        let rejoin = |group_info: Vec<u8>, expected_epoch: u64, min_epoch: u64| {
            carol.client.rejoin_group(
                group_info,
                group_uuid.clone(),
                expected_epoch,
                min_epoch,
                uuids(&[&alice]),
                Vec::new(),
                Vec::new(),
            )
        };

        // Below the epoch Carol applied, whether her host passes it as the
        // floor or the record of the deletion holds it alone.
        let group_info = alice_group.rejoin_group_info().unwrap();

        for min_epoch in [epoch + 2, epoch + 1] {
            assert!(matches!(
                rejoin(group_info.clone(), epoch + 1, min_epoch).unwrap_err(),
                MlsError::InvalidMessage
            ));
        }

        alice_group.update().unwrap();
        accept(alice_group);

        let rejoined = rejoin(
            alice_group.rejoin_group_info().unwrap(),
            epoch + 2,
            epoch + 2,
        )
        .unwrap();

        assert!(matches!(
            alice_group
                .process_incoming_message(rejoined.commit, created_by(&alice))
                .unwrap(),
            ProcessedMessage::Commit { committer_user_uuid, .. }
                if committer_user_uuid == Some(carol.uuid.clone())
        ));

        let carol_group = carol.client.load_group(rejoined.mls_group_id).unwrap();

        assert_eq!(carol_group.epoch().unwrap(), epoch + 3);
        assert_eq!(alice_group.epoch().unwrap(), epoch + 3);
        assert_eq!(
            carol_group.content_key(group_uuid.clone()).unwrap(),
            alice_group.content_key(group_uuid).unwrap()
        );
    }

    #[test]
    fn test_an_addition_by_anybody_but_the_creator_is_refused_and_nothing_stored() {
        // Bob, a member, commits a stranger in, while Alice, the creator, has
        // his removal pending. Dave has left, which lets Bob remove him, and
        // nothing more.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();
        let dave = TestUser::new();

        let groups = establish_group(&alice, &[&bob, &carol, &dave]);
        let (alice_group, bob_group, carol_group) = (&groups[0], &groups[1], &groups[2]);

        let policy = commit_policy(&alice.uuid, &[&dave.uuid]);
        let epoch = alice_group.epoch().unwrap();

        let intrusion = bob_group
            .add_members(stranger_invitations(1), None)
            .unwrap()
            .commit;

        let removal = alice_group.remove_members(vec![bob.uuid.clone()]).unwrap();

        for (user, group) in [(&alice, alice_group), (&carol, carol_group)] {
            let before = user.store.records();

            let error = group
                .process_incoming_message(intrusion.clone(), policy.clone())
                .expect_err("an addition from anybody but the creator must be refused");

            assert!(matches!(error, MlsError::UnauthorizedChange));

            // Nothing was stored, nor kept in memory.
            assert_eq!(user.store.records(), before);
            assert_eq!(group.epoch().unwrap(), epoch);
            assert_eq!(group.members().unwrap().len(), 4);
        }

        // Alice's removal is still pending, as it would not be had Bob's Commit
        // been applied, and it is the one Carol follows.
        assert!(alice_group.has_pending_commit().unwrap());

        assert!(matches!(
            carol_group
                .process_incoming_message(removal, policy)
                .unwrap(),
            ProcessedMessage::Commit { .. }
        ));

        accept(alice_group);

        let mut expected = uuids(&[&alice, &carol, &dave]);
        expected.sort();

        assert_eq!(member_uuids(alice_group), expected);
        assert_eq!(member_uuids(carol_group), expected);
    }

    #[test]
    fn test_a_proposal_is_refused_from_any_member_where_a_commit_policy_is_held() {
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let groups = establish_group(&alice, &[&bob, &carol]);
        let (alice_group, bob_group, carol_group) = (&groups[0], &groups[1], &groups[2]);

        // Carol, leaving, proposes her own removal, which the creator refuses
        // like everybody else, even with her departed.
        let policy = commit_policy(&alice.uuid, &[&carol.uuid]);
        let leaving = carol_group.propose_self_remove().unwrap();

        assert!(matches!(
            alice_group
                .process_incoming_message(leaving.clone(), policy.clone())
                .unwrap_err(),
            MlsError::UnauthorizedChange
        ));

        // A proposal of the creator's own goes the same way.
        let creators = alice_group.propose_self_remove().unwrap();

        let before = bob.store.records();

        for proposal in [leaving, creators] {
            assert!(matches!(
                bob_group
                    .process_incoming_message(proposal, policy.clone())
                    .unwrap_err(),
                MlsError::UnauthorizedChange
            ));
        }

        // Nothing was stored, nor kept: Bob still sends, which a proposal kept
        // would stop until somebody committed it.
        assert_eq!(bob.store.records(), before);

        bob_group
            .encrypt_application_message(b"still here".to_vec())
            .unwrap();
    }

    #[test]
    fn test_a_commit_the_policy_does_not_allow_is_refused_before_what_it_carries_is_checked() {
        // Bob, a member, commits Dave in under a key of his own making. Alice,
        // the creator, has Dave's real key pinned, Carol none.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();
        let dave = TestUser::new();

        establish_group(&alice, &[&dave]);

        let groups = establish_group(&alice, &[&bob, &carol]);
        let (alice_group, bob_group, carol_group) = (&groups[0], &groups[1], &groups[2]);

        let forged_dave = InviteeKeyPackage {
            user_uuid: dave.uuid.clone(),
            key_package: plain_client(dave.uuid.clone())
                .generate_key_package_message(
                    ExtensionList::default(),
                    ExtensionList::default(),
                    None,
                )
                .unwrap()
                .to_bytes()
                .unwrap(),
        };

        let intrusion = bob_group
            .add_members(vec![forged_dave], None)
            .unwrap()
            .commit;

        // Both refuse it for who committed it, Alice without telling of a key
        // Dave never changed.
        for (user, group) in [(&alice, alice_group), (&carol, carol_group)] {
            let before = user.store.records();

            assert!(matches!(
                group
                    .process_incoming_message(intrusion.clone(), created_by(&alice))
                    .unwrap_err(),
                MlsError::UnauthorizedChange
            ));

            assert_eq!(user.store.records(), before);
        }
    }

    #[test]
    fn test_a_removal_of_departed_members_by_any_member_is_applied() {
        // Carol and Dave have left, and Bob, a member, commits their removal
        // while Alice, the creator, is away.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();
        let dave = TestUser::new();
        let erin = TestUser::new();

        let groups = establish_group(&alice, &[&bob, &carol, &dave, &erin]);
        let (alice_group, bob_group, erin_group) = (&groups[0], &groups[1], &groups[4]);

        // The server stored it with both, in whatever order, a member named
        // twice counting once.
        let policy = commit_policy(&alice.uuid, &[&dave.uuid, &carol.uuid, &dave.uuid]);
        let epoch = alice_group.epoch().unwrap();

        let removal = bob_group
            .remove_members(vec![carol.uuid.clone(), dave.uuid.clone()])
            .unwrap();

        // Each member who reads it is told who removed them.
        for group in [alice_group, erin_group] {
            match group
                .process_incoming_message(removal.clone(), policy.clone())
                .unwrap()
            {
                ProcessedMessage::Commit {
                    committer_user_uuid,
                    removed_self,
                    ..
                } => {
                    assert_eq!(committer_user_uuid, Some(bob.uuid.clone()));
                    assert!(!removed_self);
                }
                other => panic!("expected a commit, got {:?}", other_kind(&other)),
            }
        }

        accept(bob_group);

        let mut expected = uuids(&[&alice, &bob, &erin]);
        expected.sort();

        for group in [alice_group, bob_group, erin_group] {
            assert_eq!(member_uuids(group), expected);
            assert_eq!(group.epoch().unwrap(), epoch + 1);
        }

        // Alice still changes the group as she likes once she is back, her
        // Commit stored with nobody departed.
        let removal = alice_group.remove_members(vec![erin.uuid.clone()]).unwrap();

        assert!(matches!(
            bob_group
                .process_incoming_message(removal, created_by(&alice))
                .unwrap(),
            ProcessedMessage::Commit { committer_user_uuid, .. }
                if committer_user_uuid == Some(alice.uuid.clone())
        ));
    }

    #[test]
    fn test_a_removal_of_fewer_departed_members_than_the_server_stored_it_with_is_refused() {
        // Carol and Dave have left, and Bob, a member, names them both to the
        // server but removes Carol alone, which would leave Dave's leaf in
        // the tree once the server counts him as removed.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();
        let dave = TestUser::new();
        let erin = TestUser::new();

        let groups = establish_group(&alice, &[&bob, &carol, &dave, &erin]);
        let (alice_group, bob_group, erin_group) = (&groups[0], &groups[1], &groups[4]);

        let stored_with = commit_policy(&alice.uuid, &[&carol.uuid, &dave.uuid]);
        let epoch = alice_group.epoch().unwrap();

        let removal = bob_group.remove_members(vec![carol.uuid.clone()]).unwrap();

        let mut expected = uuids(&[&alice, &bob, &carol, &dave, &erin]);
        expected.sort();

        for (user, group) in [(&alice, alice_group), (&erin, erin_group)] {
            let before = user.store.records();

            assert!(matches!(
                group
                    .process_incoming_message(removal.clone(), stored_with.clone())
                    .unwrap_err(),
                MlsError::UnauthorizedChange
            ));

            // Nothing was stored, nor kept in memory: the group loaded again
            // is the one there was.
            assert_eq!(user.store.records(), before);
            assert_eq!(group.epoch().unwrap(), epoch);
            assert_eq!(member_uuids(group), expected);

            let reloaded = user
                .client
                .load_group(group.mls_group_id().unwrap())
                .unwrap();

            assert_eq!(reloaded.epoch().unwrap(), epoch);
            assert_eq!(member_uuids(&reloaded), expected);

            // Stored with Carol alone, the same Commit is applied.
            assert!(matches!(
                reloaded
                    .process_incoming_message(
                        removal.clone(),
                        commit_policy(&alice.uuid, &[&carol.uuid])
                    )
                    .unwrap(),
                ProcessedMessage::Commit { committer_user_uuid, .. }
                    if committer_user_uuid == Some(bob.uuid.clone())
            ));

            assert_eq!(reloaded.epoch().unwrap(), epoch + 1);
            assert!(!member_uuids(&reloaded).contains(&carol.uuid));
        }
    }

    #[test]
    fn test_a_member_but_the_creator_may_remove_nobody_but_departed_members() {
        // Carol has left, and Bob, a member, tries what only Alice, the
        // creator, may do: an update of his own leaf too, which, stored with
        // Carol departed, would take the place of her removal.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();
        let dave = TestUser::new();

        let groups = establish_group(&alice, &[&bob, &carol, &dave]);
        let (alice_group, bob_group, dave_group) = (&groups[0], &groups[1], &groups[3]);

        let policy = commit_policy(&alice.uuid, &[&carol.uuid]);
        let epoch = alice_group.epoch().unwrap();

        let attempts = [
            (
                "a removal of a member still in the group",
                vec![dave.uuid.clone()],
            ),
            (
                "a removal of a departed member and one still in the group",
                vec![carol.uuid.clone(), dave.uuid.clone()],
            ),
            ("a removal of the creator", vec![alice.uuid.clone()]),
            ("an update stored with a departed member", Vec::new()),
        ]
        .map(|(attempt, removed)| {
            let commit = if removed.is_empty() {
                bob_group.update().unwrap()
            } else {
                bob_group.remove_members(removed).unwrap()
            };

            bob_group.clear_pending_commit().unwrap();

            (attempt, commit)
        });

        for (user, group) in [(&alice, alice_group), (&dave, dave_group)] {
            let before = user.store.records();

            for (attempt, commit) in &attempts {
                assert!(
                    matches!(
                        group
                            .process_incoming_message(commit.clone(), policy.clone())
                            .unwrap_err(),
                        MlsError::UnauthorizedChange
                    ),
                    "{attempt} must be refused"
                );
            }

            // Nothing was stored, nor kept in memory.
            assert_eq!(user.store.records(), before);
            assert_eq!(group.epoch().unwrap(), epoch);
            assert_eq!(group.members().unwrap().len(), 4);
        }
    }

    #[test]
    fn test_a_removal_of_departed_members_carrying_anything_more_is_refused_by_every_member() {
        // Mallory, a member playing a plain mls-rs client, removes a stranger
        // who has left, slipping something more into each Commit. Alice, the
        // creator, has her pinned, Bob nobody.
        let alice = TestUser::new();
        let bob = TestUser::new();

        let mut group = establish_group_with_mallory(&alice, &bob, 1, false);

        let departed = group.stranger_uuids[0].clone();
        let policy = commit_policy(&alice.uuid, &[&departed]);
        let epoch = group.alice_group.epoch().unwrap();

        let departed_index = group
            .mallory_group
            .member_with_identity(departed.as_bytes())
            .unwrap()
            .index;

        let mallory = &mut group.mallory_group;

        let addition = mallory
            .commit_builder()
            .remove_member(departed_index)
            .unwrap()
            .add_member(MlsMessage::from_bytes(&stranger_invitations(1)[0].key_package).unwrap())
            .unwrap()
            .build()
            .unwrap();
        mallory.clear_pending_commit();

        let extensions = mallory.context().extensions.clone();
        let context_change = mallory
            .commit_builder()
            .remove_member(departed_index)
            .unwrap()
            .set_group_context_ext(extensions)
            .unwrap()
            .build()
            .unwrap();
        mallory.clear_pending_commit();

        for (user, member_group) in [(&alice, &group.alice_group), (&bob, &group.bob_group)] {
            let before = user.store.records();

            for (attempt, commit) in [
                ("an addition", &addition),
                ("a change to the group context", &context_change),
            ] {
                assert!(
                    matches!(
                        member_group
                            .process_incoming_message(
                                commit.commit_message.to_bytes().unwrap(),
                                policy.clone()
                            )
                            .unwrap_err(),
                        MlsError::UnauthorizedChange
                    ),
                    "a removal carrying {attempt} must be refused"
                );
            }

            assert_eq!(user.store.records(), before);
            assert_eq!(member_group.epoch().unwrap(), epoch);
        }

        // A removal whose update path gives Mallory's leaf a signature key of
        // her own making, under her name or under that of the member it
        // removes, is refused with the same error by both, whatever each has
        // pinned: Alice, who seated them, has keys pinned for Mallory and the
        // departed member, and Bob none for either. Refused by the pins, it
        // would be an `IdentityKeyMismatch` on Alice's device, which waits on
        // it, and a `ProtocolFailed` on Bob's, which refuses it for good, and
        // Alice would never replace it.
        let crypto_provider = crypto_provider();
        let cipher_suite_provider = crypto_provider.cipher_suite_provider(CIPHER_SUITE).unwrap();

        let leaf_changes = [
            ("her key", group.mallory_uuid.clone()),
            ("her leaf to the departed member", departed.clone()),
        ]
        .map(|(change, user_uuid)| {
            let (secret, public) = cipher_suite_provider.signature_key_generate().unwrap();
            let credential = BasicCredential::new(user_uuid.into_bytes()).into_credential();

            let mallory = &mut group.mallory_group;

            let commit = mallory
                .commit_builder()
                .remove_member(departed_index)
                .unwrap()
                .set_new_signing_identity(secret, SigningIdentity::new(credential, public))
                .build()
                .unwrap()
                .commit_message
                .to_bytes()
                .unwrap();
            mallory.clear_pending_commit();

            (change, commit)
        });

        for (user, member_group) in [(&alice, &group.alice_group), (&bob, &group.bob_group)] {
            let before = user.store.records();

            for (change, commit) in &leaf_changes {
                assert!(
                    matches!(
                        member_group
                            .process_incoming_message(commit.clone(), policy.clone())
                            .unwrap_err(),
                        MlsError::UnauthorizedChange
                    ),
                    "a removal changing {change} must be refused alike"
                );
            }

            assert_eq!(user.store.records(), before);
            assert_eq!(member_group.epoch().unwrap(), epoch);
        }

        // The removal and nothing more, its update path holding the key
        // Mallory's leaf had, is applied by both.
        let removal = group
            .mallory_group
            .commit_builder()
            .remove_member(departed_index)
            .unwrap()
            .build()
            .unwrap()
            .commit_message
            .to_bytes()
            .unwrap();

        for member_group in [&group.alice_group, &group.bob_group] {
            assert!(matches!(
                member_group
                    .process_incoming_message(removal.clone(), policy.clone())
                    .unwrap(),
                ProcessedMessage::Commit { committer_user_uuid, .. }
                    if committer_user_uuid == Some(group.mallory_uuid.clone())
            ));
            assert!(!member_uuids(member_group).contains(&departed));
        }
    }

    #[test]
    fn test_an_update_giving_its_committer_another_key_is_refused_by_every_member() {
        // Mallory, a member playing a plain mls-rs client, sends an update of
        // nothing but her leaf, under a signature key of her own making, under
        // her name or under that of somebody outside the group. Alice, the
        // creator, has her pinned, Bob nobody. Stored with nobody departed, it
        // is held to her leaf, and refused with the same error by both, before
        // any pin, as it is were Mallory the creator: the creator's update is
        // held to their leaf too.
        let alice = TestUser::new();
        let bob = TestUser::new();

        let mut group = establish_group_with_mallory(&alice, &bob, 0, false);
        let epoch = group.alice_group.epoch().unwrap();

        let crypto_provider = crypto_provider();
        let cipher_suite_provider = crypto_provider.cipher_suite_provider(CIPHER_SUITE).unwrap();

        let leaf_changes = [
            ("her key", group.mallory_uuid.clone()),
            ("her leaf to a stranger", Uuid::new_v4().to_string()),
        ]
        .map(|(change, user_uuid)| {
            let (secret, public) = cipher_suite_provider.signature_key_generate().unwrap();
            let credential = BasicCredential::new(user_uuid.into_bytes()).into_credential();

            let mallory = &mut group.mallory_group;

            let commit = mallory
                .commit_builder()
                .set_new_signing_identity(secret, SigningIdentity::new(credential, public))
                .build()
                .unwrap()
                .commit_message
                .to_bytes()
                .unwrap();
            mallory.clear_pending_commit();

            (change, commit)
        });

        for (user, member_group) in [(&alice, &group.alice_group), (&bob, &group.bob_group)] {
            let before = user.store.records();

            for (creator, policy) in [
                ("Alice", created_by(&alice)),
                ("Mallory", commit_policy(&group.mallory_uuid, &[])),
            ] {
                for (change, commit) in &leaf_changes {
                    assert!(
                        matches!(
                            member_group
                                .process_incoming_message(commit.clone(), policy.clone())
                                .unwrap_err(),
                            MlsError::UnauthorizedChange
                        ),
                        "an update changing {change} must be refused alike, {creator} the creator"
                    );
                }
            }

            assert_eq!(user.store.records(), before);
            assert_eq!(member_group.epoch().unwrap(), epoch);
        }

        // Her update keeping the key her leaf had is taken by both.
        let update = group
            .mallory_group
            .commit_builder()
            .build()
            .unwrap()
            .commit_message
            .to_bytes()
            .unwrap();

        for member_group in [&group.alice_group, &group.bob_group] {
            assert!(matches!(
                member_group
                    .process_incoming_message(update.clone(), created_by(&alice))
                    .unwrap(),
                ProcessedMessage::Commit { committer_user_uuid, .. }
                    if committer_user_uuid == Some(group.mallory_uuid.clone())
            ));
            assert_eq!(member_group.epoch().unwrap(), epoch + 1);
        }
    }

    #[test]
    fn test_creating_a_group_leaves_it_at_epoch_1() {
        // The DuckCount API starts every group at generation 1, the epoch its
        // creation leaves it in, whose content key its information is sealed
        // under.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        for group in establish_group(&alice, &[&bob, &carol]) {
            assert_eq!(group.epoch().unwrap(), 1);
        }
    }

    #[test]
    fn test_the_content_key_is_what_the_mls_exporter_derives_under_its_label_and_the_group_uuid() {
        let alice = TestUser::new();
        let bob = TestUser::new();

        let group = establish_group_with_mallory(&alice, &bob, 0, true);

        let exported = group
            .mallory_group
            .export_secret(
                b"DuckCount 1.0 Group content key",
                group.group_uuid.as_bytes(),
                32,
            )
            .unwrap();

        for member_group in [&group.alice_group, &group.bob_group] {
            assert_eq!(
                member_group.content_key(group.group_uuid.clone()).unwrap(),
                exported.as_bytes()
            );
        }
    }

    /// The content key is what a group exports under DuckCount's label, the
    /// group's UUID and 32 bytes.
    #[test]
    fn test_the_content_key_is_what_a_group_exports_under_duckcounts_label_and_its_uuid() {
        let alice = TestUser::new();
        let bob = TestUser::new();

        let group = establish_group_with_mallory(&alice, &bob, 0, true);
        let group_uuid = group.group_uuid.as_bytes();

        for member_group in [&group.alice_group, &group.bob_group] {
            assert_eq!(
                member_group
                    .0
                    .export_secret(b"DuckCount 1.0 Group content key", group_uuid, 32)
                    .unwrap(),
                member_group.content_key(group.group_uuid.clone()).unwrap()
            );
        }
    }

    /// The content key after a pending Commit is what a group exports after
    /// it under DuckCount's label, the group's UUID and 32 bytes.
    #[test]
    fn test_the_content_key_after_a_pending_commit_is_what_a_group_exports_after_it() {
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_uuid = new_group_uuid();
        let groups = establish_group_as(&group_uuid, &alice, &[&bob, &carol]);
        let alice_group = &groups[0];

        alice_group
            .remove_members(vec![carol.uuid.clone()])
            .unwrap();

        assert_eq!(
            alice_group
                .0
                .export_secret_after_pending_commit(
                    b"DuckCount 1.0 Group content key",
                    group_uuid.as_bytes(),
                    32,
                )
                .unwrap(),
            alice_group
                .content_key_after_pending_commit(group_uuid.clone())
                .unwrap()
        );
    }

    #[test]
    fn test_a_welcome_payload_reaches_every_invitee_from_its_author() {
        // The payload rides a GroupInfo extension of the private-use range,
        // which no member lists among its capabilities: mls-rs carries it all
        // the same.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_key = b"thirty-two bytes of a group key!".to_vec();
        let group_uuid = new_group_uuid();

        let creation = alice
            .client
            .create_group(
                Some(group_uuid.clone()),
                vec![bob.invitation(), carol.invitation()],
                Some(group_key.clone()),
            )
            .unwrap();

        let welcome = creation.welcome;

        // Encrypted to the invitees, so the server relaying it never sees it.
        assert!(
            !welcome
                .windows(group_key.len())
                .any(|window| window == group_key)
        );

        for (user, other) in [(&bob, &carol), (&carol, &bob)] {
            let inspection = user
                .client
                .inspect_welcome(welcome.clone(), Some(group_uuid.clone()))
                .unwrap();

            assert_eq!(inspection.welcome_payload, Some(group_key.clone()));
            assert_eq!(inspection.committer_user_uuid, alice.uuid);

            user.client
                .join_group(
                    welcome.clone(),
                    Some(group_uuid.clone()),
                    uuids(&[&alice, other]),
                    true,
                )
                .unwrap();
        }
    }

    #[test]
    fn test_a_welcome_given_no_payload_carries_none() {
        // What a contact request sends: a group shared with one peer, and
        // nothing beside it.
        let alice = TestUser::new();
        let bob = TestUser::new();

        let creation = alice
            .client
            .create_group(None, vec![bob.invitation()], None)
            .unwrap();

        let inspection = bob.client.inspect_welcome(creation.welcome, None).unwrap();

        assert_eq!(inspection.welcome_payload, None);
        assert_eq!(inspection.committer_user_uuid, alice.uuid);
    }

    #[test]
    fn test_a_member_added_later_gets_the_payload_of_the_welcome_adding_them() {
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_uuid = new_group_uuid();

        let creation = alice
            .client
            .create_group(
                Some(group_uuid.clone()),
                vec![bob.invitation()],
                Some(b"for bob".to_vec()),
            )
            .unwrap();

        let bob_group_id = bob
            .client
            .join_group(
                creation.welcome,
                Some(group_uuid.clone()),
                uuids(&[&alice]),
                true,
            )
            .unwrap();

        let alice_group = alice.client.load_group(creation.mls_group_id).unwrap();
        let bob_group = bob.client.load_group(bob_group_id.mls_group_id).unwrap();

        // Bob, not the creator, commits Carol in, handing her something else.
        let output = bob_group
            .add_members(vec![carol.invitation()], Some(b"for carol".to_vec()))
            .unwrap();

        alice_group
            .process_incoming_message(output.commit, None)
            .unwrap();
        accept(&bob_group);

        let inspection = carol
            .client
            .inspect_welcome(output.welcome.clone(), Some(group_uuid.clone()))
            .unwrap();

        assert_eq!(inspection.committer_user_uuid, bob.uuid);
        assert_eq!(inspection.welcome_payload, Some(b"for carol".to_vec()));

        carol
            .client
            .join_group(
                output.welcome,
                Some(group_uuid),
                uuids(&[&alice, &bob]),
                true,
            )
            .unwrap();
    }

    /// `message`, a PrivateMessage sent to the group `group_id`, with the
    /// content type its header names changed from `from` to `to`.
    fn relabelled(
        mut message: Vec<u8>,
        group_id: &[u8],
        from: ContentType,
        to: ContentType,
    ) -> Vec<u8> {
        // The version and the wire format, two bytes each, then the group id
        // behind its variable-length size, then the eight-byte epoch.
        let size_length = if group_id.len() < 64 { 1 } else { 2 };
        let offset = 2 + 2 + size_length + group_id.len() + 8;

        assert_eq!(
            message[offset], from as u8,
            "the header is not laid out as expected"
        );

        message[offset] = to as u8;
        message
    }

    #[test]
    fn test_a_removal_of_departed_members_labelled_as_an_application_message_is_not_applied() {
        // `POST /groups/{uuid}/messages` keeps Commits out by the label it
        // reads, so Bob, a member, relabels his removal of Carol, who has
        // left, to have it stored there. Members read it as what it is
        // labelled, and it fails to open.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();
        let dave = TestUser::new();

        let groups = establish_group(&alice, &[&bob, &carol, &dave]);
        let (alice_group, bob_group, dave_group) = (&groups[0], &groups[1], &groups[3]);

        let policy = commit_policy(&alice.uuid, &[&carol.uuid]);
        let epoch = alice_group.epoch().unwrap();

        let removal = bob_group.remove_members(vec![carol.uuid.clone()]).unwrap();

        let relabelled = relabelled(
            removal.clone(),
            &alice_group.mls_group_id().unwrap(),
            ContentType::Commit,
            ContentType::Application,
        );

        for (user, group) in [(&alice, alice_group), (&dave, dave_group)] {
            let before = user.store.records();

            assert!(matches!(
                group
                    .process_incoming_message(relabelled.clone(), policy.clone())
                    .unwrap_err(),
                MlsError::ProtocolFailed(_)
            ));

            assert_eq!(user.store.records(), before);
            assert_eq!(group.epoch().unwrap(), epoch);
            assert_eq!(group.members().unwrap().len(), 4);

            // Refused for its label alone: as Bob sent it, it is applied.
            assert!(matches!(
                group
                    .process_incoming_message(removal.clone(), policy.clone())
                    .unwrap(),
                ProcessedMessage::Commit { .. }
            ));
        }
    }

    /// Pins the ids groups are derived and stored under: SHA3-256 of the
    /// domain then the UUID's text, or then the nonce. Changing either leaves
    /// every group stored so far under an id nothing derives any more.
    #[test]
    fn test_group_ids_are_derived_as_known() {
        let group_uuid = "01234567-89ab-4cde-8f01-23456789abcd";
        let nonce = (0u8..32).collect::<Vec<_>>();

        assert_eq!(
            to_hex(&DUCKCOUNT_GROUP_IDS.server_group_id(group_uuid)),
            "20c344e856c124b70a039fcf7fe0ab1ad8c0056af8b1df0ce42dbe1869cedf64"
        );
        assert_eq!(
            to_hex(&DUCKCOUNT_GROUP_IDS.nonce_group_id(&nonce)),
            "5583c4314d269c78b4ef396854e32fca0bc61ed4716e93667ba462aa16cf5a34"
        );

        assert_eq!(
            DUCKCOUNT_GROUP_IDS.server_group_id(group_uuid),
            group_id::server_group_id(b"DuckCount MLS group id v1", group_uuid)
        );
        assert_eq!(
            DUCKCOUNT_GROUP_IDS.nonce_group_id(&nonce),
            group_id::nonce_group_id(b"DuckCount MLS channel id v1", &nonce)
        );
    }

    /// Pins the GroupInfo extensions a Welcome carries a channel's nonce and
    /// the host's payload in, which joiners look up by type.
    #[test]
    fn test_a_welcome_s_extensions_are_of_known_types() {
        assert_eq!(CHANNEL_NONCE_EXTENSION, ExtensionType::new(0xF0DD));
        assert_eq!(
            DUCKCOUNT_GROUP_IDS.nonce_extension,
            ExtensionType::new(0xF0DD)
        );
        assert_eq!(WELCOME_PAYLOAD_EXTENSION, ExtensionType::new(0xF0DC));

        assert_eq!(
            welcome_payload_extensions(Some(b"p".to_vec())).to_vec(),
            [Extension::new(ExtensionType::new(0xF0DC), b"p".to_vec())]
        );
        assert!(welcome_payload_extensions(None).is_empty());
    }

    #[test]
    fn test_a_new_group_s_id_is_derived_from_its_uuid_or_from_the_nonce_its_welcome_carries() {
        let group_uuid = new_group_uuid();

        let (group_id, extensions) = DUCKCOUNT_GROUP_IDS.new_mls_group_id(Some(&group_uuid));

        assert_eq!(group_id, DUCKCOUNT_GROUP_IDS.server_group_id(&group_uuid));
        assert!(extensions.is_empty());

        let (group_id, extensions) = DUCKCOUNT_GROUP_IDS.new_mls_group_id(None);

        let [nonce] = extensions.as_slice() else {
            panic!("a channel's Welcome carries its nonce alone");
        };

        assert_eq!(nonce.extension_type, ExtensionType::new(0xF0DD));
        assert_eq!(nonce.extension_data.len(), 32);
        assert_eq!(
            group_id,
            DUCKCOUNT_GROUP_IDS.nonce_group_id(&nonce.extension_data)
        );
    }

    /// Pins the order a channel's Welcome carries its GroupInfo extensions
    /// in, as they are signed: the nonce, then the payload, then the tree
    /// mls-rs adds.
    #[test]
    fn test_a_channel_s_welcome_carries_its_nonce_then_its_payload() {
        let alice = TestUser::new();

        let joiner_uuid = Uuid::new_v4().to_string();
        let joiner = plain_client(joiner_uuid.clone());

        let key_package = joiner
            .generate_key_package_message(ExtensionList::default(), ExtensionList::default(), None)
            .unwrap()
            .to_bytes()
            .unwrap();

        let creation = alice
            .client
            .create_group(
                None,
                vec![InviteeKeyPackage {
                    user_uuid: joiner_uuid,
                    key_package,
                }],
                Some(b"payload".to_vec()),
            )
            .unwrap();

        let (_, joined) = joiner
            .join_group(
                None,
                &MlsMessage::from_bytes(&creation.welcome).unwrap(),
                None,
            )
            .unwrap();

        let extensions = joined.group_info_extensions;

        assert_eq!(
            extensions
                .iter()
                .map(|extension| extension.extension_type)
                .collect::<Vec<_>>(),
            [
                ExtensionType::new(0xF0DD),
                ExtensionType::new(0xF0DC),
                ExtensionType::RATCHET_TREE,
            ]
        );
        assert_eq!(
            creation.mls_group_id,
            DUCKCOUNT_GROUP_IDS.nonce_group_id(&extensions[0].extension_data)
        );
        assert_eq!(extensions[1].extension_data, b"payload");
    }

    /// A GroupInfo extension of a type no DuckCount extension takes, standing
    /// in for another product's.
    fn product_extensions() -> ExtensionList {
        [Extension::new(
            ExtensionType::new(0xF0AB),
            b"product".to_vec(),
        )]
        .into_iter()
        .collect()
    }

    /// The types of `extensions`, in the order they are signed.
    fn extension_types(extensions: &ExtensionList) -> Vec<ExtensionType> {
        extensions
            .iter()
            .map(|extension| extension.extension_type)
            .collect()
    }

    /// DuckCount's payload is one of the GroupInfo extensions a Welcome
    /// carries, of its own type: none is read from extensions of another.
    #[test]
    fn test_a_welcome_payload_is_one_of_the_group_info_extensions_a_welcome_carries() {
        let alice = TestUser::new();
        let bob = TestUser::new();

        let channel = alice
            .client
            .0
            .create_group_with_extensions(None, vec![bob.invitation()], product_extensions())
            .unwrap();

        // None of DuckCount's payload, which no extension of its type carries.
        assert_eq!(
            bob.client
                .inspect_welcome(channel.welcome, None)
                .unwrap()
                .welcome_payload,
            None
        );

        // DuckCount's payload is one such extension, read back from it.
        let group_uuid = new_group_uuid();

        let creation = alice
            .client
            .create_group(
                Some(group_uuid.clone()),
                vec![bob.invitation()],
                Some(b"payload".to_vec()),
            )
            .unwrap();

        let contents = bob
            .client
            .0
            .inspect_welcome_contents(creation.welcome, Some(group_uuid))
            .unwrap();

        assert_eq!(
            extension_types(&contents.group_info_extensions),
            [ExtensionType::new(0xF0DC), ExtensionType::RATCHET_TREE]
        );
        assert_eq!(
            welcome_payload(&contents.group_info_extensions),
            Some(b"payload".to_vec())
        );
    }

    /// A plain mls-rs client for `user_uuid`, running the rules of this library
    /// and keeping everything in memory.
    ///
    /// Opening an [`MlsClient`] derives its sealing key from the secret, slowly
    /// by design, which a test that needs a hundred members cannot afford a
    /// hundred times.
    fn plain_client(user_uuid: String) -> Client<impl MlsConfig> {
        plain_client_storing_in(user_uuid, InMemoryGroupStateStorage::new())
    }

    /// [`plain_client`], storing its groups in `group_states`.
    fn plain_client_storing_in(
        user_uuid: String,
        group_states: impl GroupStateStorage + Clone + 'static,
    ) -> Client<impl MlsConfig> {
        let crypto_provider = crypto_provider();
        let cipher_suite_provider = crypto_provider.cipher_suite_provider(CIPHER_SUITE).unwrap();
        let (secret, public) = cipher_suite_provider.signature_key_generate().unwrap();

        Client::builder()
            .group_state_storage(group_states)
            .identity_provider(BasicIdentityProvider)
            .crypto_provider(crypto_provider)
            .mls_rules(mls_rules())
            .signing_identity(
                SigningIdentity::new(
                    BasicCredential::new(user_uuid.into_bytes()).into_credential(),
                    public,
                ),
                secret,
                CIPHER_SUITE,
            )
            .build()
    }

    /// The key packages of `count` users nobody has met, as the server would
    /// hand them out.
    fn stranger_invitations(count: usize) -> Vec<InviteeKeyPackage> {
        (0..count)
            .map(|_| {
                let user_uuid = Uuid::new_v4().to_string();

                let key_package = plain_client(user_uuid.clone())
                    .generate_key_package_message(
                        ExtensionList::default(),
                        ExtensionList::default(),
                        None,
                    )
                    .unwrap()
                    .to_bytes()
                    .unwrap();

                InviteeKeyPackage {
                    user_uuid,
                    key_package,
                }
            })
            .collect()
    }

    #[test]
    fn test_max_group_members_is_the_cap_the_api_enforces() {
        // The API holds its own copy of the cap: the two must move together.
        assert_eq!(max_group_members(), 100);
    }

    #[test]
    fn test_a_group_may_store_more_for_each_member_past_two_up_to_the_cap() {
        // A group of two, as a direct channel or a contact request is, may
        // store what it always could, and so may one left with a single member.
        assert_eq!(LIMITS.max_len(2), 512 * 1024);
        assert_eq!(LIMITS.max_len(1), 512 * 1024);

        assert_eq!(LIMITS.max_len(3), (512 + 12) * 1024);
        assert_eq!(LIMITS.max_len(MAX_GROUP_MEMBERS), 1_728_512);

        // A group somebody committed past the cap may store no more.
        assert_eq!(LIMITS.max_len(MAX_GROUP_MEMBERS + 1), 1_728_512);

        // At rest, less the room kept for the Commit it builds next.
        assert_eq!(LIMITS.max_len_at_rest(2), (512 - 27) * 1024);
        assert_eq!(LIMITS.max_len_at_rest(1), (512 - 27) * 1024);

        assert_eq!(LIMITS.max_len_at_rest(3), (512 + 12 - 36) * 1024);
        assert_eq!(LIMITS.max_len_at_rest(MAX_GROUP_MEMBERS), 797_696);
        assert_eq!(LIMITS.max_len_at_rest(MAX_GROUP_MEMBERS + 1), 797_696);
    }

    /// A [`GroupStateStorage`] keeping nothing, but how large the largest
    /// record it was handed is: what a group stores, measured outside any
    /// limit on what it may store.
    #[derive(Clone, Default)]
    struct LargestRecord(Arc<Mutex<usize>>);

    impl LargestRecord {
        /// How large the largest record handed over since the last call is.
        fn take(&self) -> usize {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    impl GroupStateStorage for LargestRecord {
        type Error = Infallible;

        fn state(&self, _group_id: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, Infallible> {
            Ok(None)
        }

        fn epoch(
            &self,
            _group_id: &[u8],
            _epoch_id: u64,
        ) -> Result<Option<Zeroizing<Vec<u8>>>, Infallible> {
            Ok(None)
        }

        fn write(
            &mut self,
            state: GroupState,
            epoch_inserts: Vec<EpochRecord>,
            epoch_updates: Vec<EpochRecord>,
        ) -> Result<(), Infallible> {
            let largest = epoch_inserts
                .iter()
                .chain(&epoch_updates)
                .map(|epoch| epoch.data.len())
                .fold(state.data.len(), usize::max);

            let mut recorded = self.0.lock().unwrap();
            *recorded = (*recorded).max(largest);

            Ok(())
        }

        fn max_epoch_id(&self, _group_id: &[u8]) -> Result<Option<u64>, Infallible> {
            Ok(None)
        }
    }

    #[test]
    fn test_a_group_of_a_hundred_may_hold_a_pending_addition_or_removal() {
        // Measured on a plain mls-rs creator running the rules of this library,
        // outside any limit on what a group may store: how much a pending
        // Commit adds to the group at rest, which a group stored at rest as
        // full as it may be has to have room for.
        let largest = LargestRecord::default();
        let creator = plain_client_storing_in(Uuid::new_v4().to_string(), largest.clone());

        let mut group = creator
            .create_group_with_id(
                DUCKCOUNT_GROUP_IDS.server_group_id(&new_group_uuid()),
                ExtensionList::default(),
                ExtensionList::default(),
                None,
            )
            .unwrap();

        // Ninety-nine members, the creator included.
        let mut commit_builder = group.commit_builder();

        for invitation in stranger_invitations(MAX_GROUP_MEMBERS - 2) {
            commit_builder = commit_builder
                .add_member(MlsMessage::from_bytes(&invitation.key_package).unwrap())
                .unwrap();
        }

        commit_builder.build().unwrap();
        group.apply_pending_commit().unwrap();
        group.write_to_storage().unwrap();

        let at_rest_of_ninety_nine = largest.take();

        // A hundredth pending.
        let hundredth = stranger_invitations(1).remove(0);

        group
            .commit_builder()
            .add_member(MlsMessage::from_bytes(&hundredth.key_package).unwrap())
            .unwrap()
            .build()
            .unwrap();
        group.write_to_storage().unwrap();

        let pending_addition = largest.take();

        group.apply_pending_commit().unwrap();
        group.write_to_storage().unwrap();

        let at_rest_of_a_hundred = largest.take();

        assert!(at_rest_of_a_hundred <= LIMITS.max_len_at_rest(MAX_GROUP_MEMBERS));

        // Then their removal.
        let hundredth_index = group
            .member_with_identity(hundredth.user_uuid.as_bytes())
            .unwrap()
            .index;

        group
            .commit_builder()
            .remove_member(hundredth_index)
            .unwrap()
            .build()
            .unwrap();
        group.write_to_storage().unwrap();

        let pending_removal = largest.take();

        for (at_rest, pending, at_rest_before) in [
            (
                at_rest_of_ninety_nine,
                pending_addition,
                MAX_GROUP_MEMBERS - 1,
            ),
            (at_rest_of_a_hundred, pending_removal, MAX_GROUP_MEMBERS),
        ] {
            // Past what a group of two may store.
            assert!(pending > LIMITS.max_len(2));

            // Within what a hundred may, from a group as full at rest as it
            // may be.
            assert!(
                LIMITS.max_len_at_rest(at_rest_before) + (pending - at_rest)
                    <= LIMITS.max_len(MAX_GROUP_MEMBERS)
            );
        }
    }

    /// A group Alice created, see [`establish_group_with_mallory`].
    struct WithMallory<C: MlsConfig> {
        group_uuid: String,
        alice_group: Arc<MlsGroup>,
        bob_group: Arc<MlsGroup>,
        mallory_uuid: String,
        mallory_group: Group<C>,
        stranger_uuids: Vec<String>,
    }

    /// Creates a group of `alice`, `bob`, Mallory, a member playing a plain
    /// mls-rs client, and `stranger_count` members nobody has met, who never
    /// join, and joins Bob and Mallory to it, Bob pinning everybody if
    /// `bob_pins_members` says so, and nobody otherwise.
    fn establish_group_with_mallory(
        alice: &TestUser,
        bob: &TestUser,
        stranger_count: usize,
        bob_pins_members: bool,
    ) -> WithMallory<impl MlsConfig> {
        let group_uuid = new_group_uuid();

        let mallory_uuid = Uuid::new_v4().to_string();
        let mallory_client = plain_client(mallory_uuid.clone());

        let mallory_invitation = InviteeKeyPackage {
            user_uuid: mallory_uuid.clone(),
            key_package: mallory_client
                .generate_key_package_message(
                    ExtensionList::default(),
                    ExtensionList::default(),
                    None,
                )
                .unwrap()
                .to_bytes()
                .unwrap(),
        };

        let strangers = stranger_invitations(stranger_count);
        let stranger_uuids = strangers
            .iter()
            .map(|stranger| stranger.user_uuid.clone())
            .collect::<Vec<_>>();

        let creation = alice
            .client
            .create_group(
                Some(group_uuid.clone()),
                strangers
                    .into_iter()
                    .chain([bob.invitation(), mallory_invitation])
                    .collect(),
                None,
            )
            .unwrap();

        let others = std::iter::once(alice.uuid.clone())
            .chain(stranger_uuids.iter().cloned())
            .chain([mallory_uuid.clone()])
            .collect();

        let joined = bob
            .client
            .join_group(
                creation.welcome.clone(),
                Some(group_uuid.clone()),
                others,
                bob_pins_members,
            )
            .unwrap();

        let welcome = MlsMessage::from_bytes(&creation.welcome).unwrap();
        let (mallory_group, _) = mallory_client.join_group(None, &welcome, None).unwrap();

        WithMallory {
            group_uuid,
            alice_group: alice.client.load_group(creation.mls_group_id).unwrap(),
            bob_group: bob.client.load_group(joined.mls_group_id).unwrap(),
            mallory_uuid,
            mallory_group,
            stranger_uuids,
        }
    }

    #[test]
    fn test_inspecting_a_welcome_names_its_committer_the_other_members_and_its_payload() {
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_key = b"thirty-two bytes of a group key!".to_vec();
        let group_uuid = new_group_uuid();

        let creation = alice
            .client
            .create_group(
                Some(group_uuid.clone()),
                vec![bob.invitation(), carol.invitation()],
                Some(group_key.clone()),
            )
            .unwrap();

        let inspection = bob
            .client
            .inspect_welcome(creation.welcome, Some(group_uuid))
            .unwrap();

        let mut others = uuids(&[&alice, &carol]);
        others.sort();

        assert_eq!(inspection.committer_user_uuid, alice.uuid);
        assert_eq!(inspection.member_uuids, others);
        assert_eq!(inspection.welcome_payload, Some(group_key));
    }

    #[test]
    fn test_a_client_signs_expenses_with_the_key_its_peers_pin() {
        let alice = TestUser::new();

        let manifest = OneTimeExpenseManifest {
            revision: 0,
            title: SealedValue {
                nonce: b"nonce".to_vec(),
                ciphertext: b"title".to_vec(),
            },
            description: SealedValue {
                nonce: b"nonce".to_vec(),
                ciphertext: b"description".to_vec(),
            },
            amount: SealedValue {
                nonce: b"nonce".to_vec(),
                ciphertext: b"amount".to_vec(),
            },
            currency: SealedValue {
                nonce: b"nonce".to_vec(),
                ciphertext: b"currency".to_vec(),
            },
            timestamp: SealedValue {
                nonce: b"nonce".to_vec(),
                ciphertext: b"timestamp".to_vec(),
            },
            beneficiaries: Vec::new(),
        };

        let signature = alice
            .client
            .sign_one_time_expense(manifest.clone())
            .unwrap();

        assert!(verify_one_time_expense(
            alice.uuid.clone(),
            alice.client.signature_public_key(),
            manifest,
            signature,
        ));
    }

    #[test]
    fn test_a_client_signs_group_information_with_the_key_its_peers_pin() {
        let alice = TestUser::new();

        let information = GroupInformation {
            group_uuid: new_group_uuid(),
            revision: 1,
            title: "Flatmates".to_string(),
            description: "Rent and groceries".to_string(),
            currency_uuid: Uuid::new_v4().to_string(),
        };

        let signature = alice
            .client
            .sign_group_information(information.clone())
            .unwrap();

        assert!(verify_group_information(
            alice.uuid.clone(),
            alice.client.signature_public_key(),
            information,
            signature,
        ));
    }

    /// A version of a group expense written by `author`, in `group_uuid`.
    fn group_expense_version(group_uuid: &str, author: &TestUser) -> GroupExpenseVersion {
        GroupExpenseVersion {
            group_uuid: group_uuid.to_string(),
            expense_uuid: Uuid::new_v4().to_string(),
            revision: 1,
            title: "Groceries".to_string(),
            description: String::new(),
            amount: "42.00".to_string(),
            timestamp: "2026-10-30T09:00:00Z".to_string(),
            creditor_uuid: author.uuid.clone(),
            beneficiaries: vec![GroupExpenseBeneficiary {
                user_uuid: author.uuid.clone(),
                share: "42.00".to_string(),
                is_share_fixed: false,
                share_percentage: None,
                share_weight: None,
            }],
            is_settlement: false,
        }
    }

    #[test]
    fn test_a_client_signs_a_group_expense_with_the_key_its_peers_pin() {
        let alice = TestUser::new();

        let version = group_expense_version(&new_group_uuid(), &alice);

        let signature = alice.client.sign_group_expense(version.clone()).unwrap();

        assert!(verify_group_expense(
            version,
            alice.uuid.clone(),
            alice.client.signature_public_key(),
            signature,
        ));
    }

    #[test]
    fn test_a_client_signs_a_group_expense_deletion_with_the_key_its_peers_pin() {
        let alice = TestUser::new();

        let version = group_expense_version(&new_group_uuid(), &alice);

        let deletion = GroupExpenseDeletion {
            group_uuid: version.group_uuid.clone(),
            expense_uuid: version.expense_uuid.clone(),
            deletion_revision: 1,
            is_deleted: true,
        };

        let signature = alice
            .client
            .sign_group_expense_deletion(deletion.clone())
            .unwrap();

        assert!(verify_group_expense_deletion(
            deletion,
            version,
            alice.uuid.clone(),
            alice.client.signature_public_key(),
            signature,
        ));
    }

    /// The key the group's tree holds for a member, as [`MlsGroup::members`]
    /// reports it, is one their group expenses check out under: what a reader
    /// goes by for a member who is no contact of theirs.
    #[test]
    fn test_a_group_expense_verifies_under_the_key_the_group_holds_for_its_author() {
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_uuid = new_group_uuid();
        let groups = establish_group_as(&group_uuid, &alice, &[&bob, &carol]);

        let version = group_expense_version(&group_uuid, &bob);
        let signature = bob.client.sign_group_expense(version.clone()).unwrap();

        let as_carol_holds_bob = groups[2]
            .members()
            .unwrap()
            .into_iter()
            .find(|member| member.user_uuid == bob.uuid)
            .unwrap();

        assert!(verify_group_expense(
            version.clone(),
            bob.uuid.clone(),
            as_carol_holds_bob.signature_key,
            signature.clone(),
        ));

        // Nor does it pass for Alice's, under the key the group holds for her.
        let as_carol_holds_alice = groups[2]
            .members()
            .unwrap()
            .into_iter()
            .find(|member| member.user_uuid == alice.uuid)
            .unwrap();

        assert!(!verify_group_expense(
            version,
            alice.uuid.clone(),
            as_carol_holds_alice.signature_key,
            signature,
        ));
    }

    /// The user the known signatures below are made as.
    const SIGNER_UUID: &str = "01234567-89ab-4cde-8f01-23456789abcd";

    /// The private key of the first test vector of RFC 8032, as mls-rs holds
    /// an Ed25519 one: the seed, then the public key.
    const SIGNATURE_PRIVATE_KEY: &str = concat!(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    );

    const SIGNATURE_PUBLIC_KEY: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    /// The client of [`SIGNER_UUID`], restored over `store` with the key pair
    /// above.
    ///
    /// Ed25519 signs the same bytes the same way every time, so what it signs
    /// is pinned by the signature: any change to a label, to what is signed or
    /// to how it is encoded changes it.
    fn known_signer(store: Arc<TestStore>) -> MlsClient {
        MlsClient::restore(
            SIGNER_UUID.to_string(),
            SECRET.to_vec(),
            store,
            from_hex(SIGNATURE_PRIVATE_KEY),
            from_hex(SIGNATURE_PUBLIC_KEY),
        )
        .unwrap()
    }

    /// `signed`, signed as [`known_signer`] signs it, but under `label`.
    fn signed_under(label: &[u8], signed: &impl mls_rs_codec::MlsEncode) -> Vec<u8> {
        sign_content::sign(
            &SignatureSecretKey::from(from_hex(SIGNATURE_PRIVATE_KEY)),
            &labelled(label, SIGNER_UUID, signed).unwrap(),
        )
        .unwrap()
    }

    fn known_sealed(field: &str) -> SealedValue {
        SealedValue {
            nonce: format!("{field} nonce").into_bytes(),
            ciphertext: format!("{field} ciphertext").into_bytes(),
        }
    }

    /// A one-time expense of two beneficiaries, listed in UUID order.
    fn known_manifest() -> OneTimeExpenseManifest {
        let beneficiary = |user_uuid: &str| OneTimeExpenseBeneficiary {
            user_uuid: user_uuid.to_string(),
            share: known_sealed("share"),
            is_share_fixed: known_sealed("is_share_fixed"),
            share_percentage: known_sealed("share_percentage"),
            share_weight: known_sealed("share_weight"),
        };

        OneTimeExpenseManifest {
            revision: 3,
            title: known_sealed("title"),
            description: known_sealed("description"),
            amount: known_sealed("amount"),
            currency: known_sealed("currency"),
            timestamp: known_sealed("timestamp"),
            beneficiaries: vec![
                beneficiary("3c9a7d41-2e6b-4f08-9a15-c47e0b2d8f63"),
                beneficiary("7f2e9b04-6d1a-4c53-8e27-0a9c5b3d1f48"),
            ],
        }
    }

    /// A group expense of two beneficiaries, listed in UUID order, one share
    /// set as a percentage and the other as parts.
    fn known_version() -> GroupExpenseVersion {
        GroupExpenseVersion {
            group_uuid: "0b4f1a0e-5c3d-8e2a-9f61-7d2c4b8a1e05".to_string(),
            expense_uuid: "8d1e5823-c00c-83b7-8212-500089e3b975".to_string(),
            revision: 3,
            title: "Dinner at the harbour".to_string(),
            description: "Fish, wine and the tip".to_string(),
            amount: "90.00".to_string(),
            timestamp: "2026-10-30T19:45:00Z".to_string(),
            creditor_uuid: "3c9a7d41-2e6b-4f08-9a15-c47e0b2d8f63".to_string(),
            beneficiaries: vec![
                GroupExpenseBeneficiary {
                    user_uuid: "3c9a7d41-2e6b-4f08-9a15-c47e0b2d8f63".to_string(),
                    share: "30.00".to_string(),
                    is_share_fixed: true,
                    share_percentage: Some("33.33".to_string()),
                    share_weight: None,
                },
                GroupExpenseBeneficiary {
                    user_uuid: "7f2e9b04-6d1a-4c53-8e27-0a9c5b3d1f48".to_string(),
                    share: "60.00".to_string(),
                    is_share_fixed: false,
                    share_percentage: None,
                    share_weight: Some("2".to_string()),
                },
            ],
            is_settlement: false,
        }
    }

    fn known_deletion() -> GroupExpenseDeletion {
        GroupExpenseDeletion {
            group_uuid: "0b4f1a0e-5c3d-8e2a-9f61-7d2c4b8a1e05".to_string(),
            expense_uuid: "8d1e5823-c00c-83b7-8212-500089e3b975".to_string(),
            deletion_revision: 1,
            is_deleted: true,
        }
    }

    #[test]
    fn test_a_client_signs_a_one_time_expense_as_known() {
        let manifest = known_manifest();

        let mut unsorted = manifest.clone();
        unsorted.beneficiaries.reverse();

        let signature = known_signer(TestStore::new())
            .sign_one_time_expense(unsorted)
            .unwrap();

        assert_eq!(
            to_hex(&signature),
            concat!(
                "e4d499e2169c13ab1b5426716985fbbbd4eae1eae1daad2f827b5d61cd1ff351",
                "e618d80bcfed1371ddefd2abe9946206ef7c35fbdb32f67e8cab0dfc7cfae60e",
            )
        );

        let verifies = |signature| {
            verify_one_time_expense(
                SIGNER_UUID.to_string(),
                from_hex(SIGNATURE_PUBLIC_KEY),
                manifest.clone(),
                signature,
            )
        };

        assert!(verifies(signature));
        assert!(!verifies(signed_under(
            one_time_expense::SETTLED_MARK_LABEL,
            &manifest
        )));
    }

    #[test]
    fn test_a_client_signs_a_settled_mark_as_known() {
        let mark = OneTimeExpenseSettledMark {
            expense_uuid: "8d1e5823-c00c-83b7-8212-500089e3b975".to_string(),
            marked_at: 1_760_400_000_000,
            is_settled: true,
        };

        let signature = known_signer(TestStore::new())
            .sign_one_time_expense_settled_mark(mark.clone())
            .unwrap();

        assert_eq!(
            to_hex(&signature),
            concat!(
                "aebb875d41b3ebbdd50e103b6e280bbedfec17da3bc22fc2affe6ad267bd7520",
                "c7e8cfb813bf1b8f3aa0aa44975518f6f055a0d444e951c8e90f89229b51130e",
            )
        );

        let verifies = |signature| {
            verify_one_time_expense_settled_mark(
                SIGNER_UUID.to_string(),
                from_hex(SIGNATURE_PUBLIC_KEY),
                mark.clone(),
                signature,
            )
        };

        assert!(verifies(signature));
        assert!(!verifies(signed_under(one_time_expense::LABEL, &mark)));
    }

    #[test]
    fn test_a_client_signs_group_information_as_known() {
        let information = GroupInformation {
            group_uuid: "0b4f1a0e-5c3d-8e2a-9f61-7d2c4b8a1e05".to_string(),
            revision: 3,
            title: "Lisbon trip".to_string(),
            description: "Flights, the flat and dinners".to_string(),
            currency_uuid: "6e0f4c2a-8b1d-4f3e-a5c7-2d9b1e8f0a64".to_string(),
        };

        let signature = known_signer(TestStore::new())
            .sign_group_information(information.clone())
            .unwrap();

        assert_eq!(
            to_hex(&signature),
            concat!(
                "dc4fb6cffe65e8375f045de2864ef9c13508523b5739f156956a2dbde530ea94",
                "9581ca194d721d5c6ffc07ba5912571bf0f6c24c23d28c19588611aa6ec7fd09",
            )
        );

        let verifies = |signature| {
            verify_group_information(
                SIGNER_UUID.to_string(),
                from_hex(SIGNATURE_PUBLIC_KEY),
                information.clone(),
                signature,
            )
        };

        assert!(verifies(signature));
        assert!(!verifies(signed_under(group_expense::LABEL, &information)));
    }

    #[test]
    fn test_a_client_signs_a_group_expense_as_known() {
        let version = known_version();

        let mut unsorted = version.clone();
        unsorted.beneficiaries.reverse();

        let signature = known_signer(TestStore::new())
            .sign_group_expense(unsorted)
            .unwrap();

        assert_eq!(
            to_hex(&signature),
            concat!(
                "5e7f5bd4202614263fdfb0391b8ee603383c6400b18fa1f5ffff30830450480a",
                "19297543f06f832cc9dfdba2e0f417eac573362b05e9e12d81c5b939149c9406",
            )
        );

        let verifies = |signature| {
            verify_group_expense(
                version.clone(),
                SIGNER_UUID.to_string(),
                from_hex(SIGNATURE_PUBLIC_KEY),
                signature,
            )
        };

        assert!(verifies(signature));
        assert!(!verifies(signed_under(
            group_expense::DELETION_LABEL,
            &version
        )));
        assert!(!verifies(signed_under(group_information::LABEL, &version)));
    }

    #[test]
    fn test_a_client_signs_a_group_expense_deletion_as_known() {
        let deletion = known_deletion();

        let signature = known_signer(TestStore::new())
            .sign_group_expense_deletion(deletion.clone())
            .unwrap();

        assert_eq!(
            to_hex(&signature),
            concat!(
                "d99bbb7c203c25f357aa47b819e4e558cf1ba8877da7d0bce95cd88a194c4b97",
                "2a3dc5e2542c748ba996282f57909988b5b9302cd311d5b9d18d145f0258bf07",
            )
        );

        let verifies = |signature| {
            verify_group_expense_deletion(
                deletion.clone(),
                known_version(),
                SIGNER_UUID.to_string(),
                from_hex(SIGNATURE_PUBLIC_KEY),
                signature,
            )
        };

        assert!(verifies(signature));
        assert!(!verifies(signed_under(group_expense::LABEL, &deletion)));
    }

    /// Seconds since the Unix epoch, as the expiry of a key package is kept.
    fn now() -> u64 {
        MlsTime::now().seconds_since_epoch()
    }

    /// When `key_package`, serialised, expires, in seconds since the Unix
    /// epoch.
    fn expiration_of(key_package: &[u8]) -> u64 {
        MlsMessage::from_bytes(key_package)
            .unwrap()
            .as_key_package()
            .unwrap()
            .expiration()
            .unwrap()
            .seconds_since_epoch()
    }

    /// Pins how long a key package is valid and kept once it has expired,
    /// ninety days each, and how many one-time key packages one publication
    /// holds at most, as the DuckCount API takes them.
    #[test]
    fn test_key_packages_are_published_and_kept_as_known() {
        assert_eq!(
            DUCKCOUNT_MLS.key_package_lifetime,
            Duration::from_secs(7_776_000)
        );
        assert_eq!(
            DUCKCOUNT_MLS.key_package_retention_after_expiry,
            Duration::from_secs(7_776_000)
        );
        assert_eq!(DUCKCOUNT_MLS.max_one_time_key_packages_per_publication, 100);

        let alice = TestUser::new();

        let before = now();
        let bundle = alice.client.generate_key_packages(150).unwrap();
        let after = now();

        assert_eq!(bundle.one_time_key_packages.len(), 100);
        assert_eq!(alice.store.count(MlsNamespace::KeyPackage), 101);

        for key_package in
            std::iter::once(&bundle.last_resort_key_package).chain(&bundle.one_time_key_packages)
        {
            assert!((before + 7_776_000..=after + 7_776_000).contains(&expiration_of(key_package)));
        }
    }

    /// Pins every value DuckCount's clients run under, which the uniffi
    /// constructors open every client with.
    #[test]
    fn test_duckcount_runs_mls_under_its_own_profile() {
        assert_eq!(
            DUCKCOUNT_MLS,
            MlsProfile {
                group_ids: DUCKCOUNT_GROUP_IDS,
                fingerprint_domain: b"DuckCount MLS identity fingerprint v1",
                group_state_limits: GroupStateLimits {
                    max_members: 100,
                    base_len: 512 * 1024,
                    len_per_member: 12 * 1024,
                    commit_room_per_member: 9 * 1024,
                },
                max_message_len: 491_520,
                key_package_lifetime: Duration::from_secs(7_776_000),
                key_package_retention_after_expiry: Duration::from_secs(7_776_000),
                last_resort_grace: Duration::from_secs(691_200),
                max_one_time_key_packages_per_publication: 100,
            }
        );
    }

    /// Pins the record of a deleted group, kept unsealed under
    /// `deleted-group/` and the group's id: when the last key package held as
    /// it went expires, then the epoch it was at, `u64::MAX` for one whose
    /// state did not open, eight bytes each, big-endian.
    #[test]
    fn test_the_record_of_a_deleted_group_is_written_as_known() {
        let alice = TestUser::new();
        let bob = TestUser::new();

        // The only key package Bob holds, which a join leaves him.
        let last_resort = bob
            .client
            .generate_key_packages(0)
            .unwrap()
            .last_resort_key_package;
        let openable_until = expiration_of(&last_resort);

        let join = || {
            let invitee = InviteeKeyPackage {
                user_uuid: bob.uuid.clone(),
                key_package: last_resort.clone(),
            };

            let creation = alice
                .client
                .create_group(None, vec![invitee], None)
                .unwrap();

            bob.client
                .join_group(creation.welcome, None, uuids(&[&alice]), true)
                .unwrap()
                .mls_group_id
        };

        let record = |group_id: &[u8]| {
            bob.store
                .get(
                    MlsNamespace::Metadata,
                    [b"deleted-group/".as_slice(), group_id].concat(),
                )
                .unwrap()
                .unwrap()
        };

        let readable = join();
        bob.client.delete_group(readable.clone()).unwrap();

        assert_eq!(
            record(&readable),
            [openable_until.to_be_bytes(), 1u64.to_be_bytes()].concat()
        );

        let unreadable = join();

        let mut sealed = bob
            .store
            .get(MlsNamespace::GroupState, unreadable.clone())
            .unwrap()
            .unwrap();
        *sealed.last_mut().unwrap() ^= 1;

        bob.store
            .put(MlsNamespace::GroupState, unreadable.clone(), sealed)
            .unwrap();
        bob.client.delete_group(unreadable.clone()).unwrap();

        assert_eq!(
            record(&unreadable),
            [openable_until.to_be_bytes(), u64::MAX.to_be_bytes()].concat()
        );
    }

    /// The key records are sealed under, for [`SECRET`] and the stored salt
    /// `salt`: Argon2id, version 0x13, 19 MiB, 2 passes and 1 lane over the
    /// salt's text.
    fn sealing_key(salt: &[u8]) -> [u8; 32] {
        let mut key = [0u8; 32];

        Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(19 * 1024, 2, 1, None).unwrap(),
        )
        .hash_password_into(SECRET, salt, &mut key)
        .unwrap();

        key
    }

    /// Opens `sealed`, read from the slot of the namespace tagged `tag` and
    /// `key`, with AES-256-GCM alone: its first 12 bytes the nonce, the rest
    /// the ciphertext, sealed for the tag then the key.
    fn open_sealed(sealing_key: &[u8; 32], tag: u8, key: &[u8], sealed: &[u8]) -> Vec<u8> {
        let (nonce, ciphertext) = sealed.split_at(12);

        Aes256Gcm::new_from_slice(sealing_key)
            .unwrap()
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &[&[tag], key].concat(),
                },
            )
            .unwrap()
    }

    /// A client opened on an empty store draws the salt it derives its
    /// sealing key with, and stores it unsealed, as the text it derives it
    /// from.
    #[test]
    fn test_a_new_client_stores_the_salt_it_seals_under_in_the_clear() {
        let alice = TestUser::new();

        let salt = alice
            .store
            .get(MlsNamespace::Metadata, b"sealing-salt".to_vec())
            .unwrap()
            .unwrap();

        // 16 random bytes, in Base64 without padding.
        assert_eq!(salt.len(), 22);
        assert!(
            salt.iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+/".contains(byte))
        );

        let signer = alice
            .store
            .get(MlsNamespace::Signer, alice.uuid.as_bytes().to_vec())
            .unwrap()
            .unwrap();

        let opened = open_sealed(&sealing_key(&salt), 6, alice.uuid.as_bytes(), &signer);

        assert!(opened.ends_with(&alice.client.signature_public_key()));
    }

    /// Pins how a record is sealed for its slot: under the key derived from
    /// the secret and the stored salt, the nonce ahead of the ciphertext, and
    /// bound to the namespace's tag then the key. Changing any of it leaves
    /// every record stored so far unreadable.
    #[test]
    fn test_records_are_sealed_as_known() {
        let sealed_namespaces = [
            (MlsNamespace::GroupState, 1),
            (MlsNamespace::GroupEpoch, 2),
            (MlsNamespace::KeyPackage, 3),
            (MlsNamespace::IdentityPin, 4),
            (MlsNamespace::Signer, 6),
        ];

        assert_eq!(MlsNamespace::Metadata.tag(), 5);

        let store = TestStore::new();
        let salt = b"AAAAAAAAAAAAAAAAAAAAAA";

        store
            .put(
                MlsNamespace::Metadata,
                b"sealing-salt".to_vec(),
                salt.to_vec(),
            )
            .unwrap();

        let host: Arc<dyn MlsStore> = store;
        let sealing = SealingKey::load_or_create(&SECRET.to_vec(), &host).unwrap();

        for (namespace, tag) in sealed_namespaces {
            assert_eq!(namespace.tag(), tag);

            let sealed = sealing.seal(namespace, b"key", b"payload").unwrap();

            assert_eq!(
                open_sealed(&sealing_key(salt), tag, b"key", &sealed),
                b"payload"
            );
        }
    }

    /// The key the pin map is stored under, in the identity pin namespace:
    /// not UTF-8, so the host's store keeps raw byte keys.
    const PIN_MAP_KEY: &[u8] = b"\xffpin-map";

    /// Pins what a client's own key pair and its pins are stored as, once
    /// opened: under the user's UUID, the record's version, the pin map's
    /// generation, as eight bytes big-endian, the private key's length, as
    /// four, then the private key and the public key; and under
    /// [`PIN_MAP_KEY`], every pin in one map, its version, its generation,
    /// its count, then each UUID, its key's length and its key, in order,
    /// every integer big-endian.
    #[test]
    fn test_the_signer_and_a_pin_are_stored_as_known() {
        let store = TestStore::new();
        let salt = b"AAAAAAAAAAAAAAAAAAAAAA";

        store
            .put(
                MlsNamespace::Metadata,
                b"sealing-salt".to_vec(),
                salt.to_vec(),
            )
            .unwrap();

        let client = known_signer(store.clone());
        let key = sealing_key(salt);

        let signer = || {
            let sealed = store
                .get(MlsNamespace::Signer, SIGNER_UUID.as_bytes().to_vec())
                .unwrap()
                .unwrap();

            open_sealed(&key, 6, SIGNER_UUID.as_bytes(), &sealed)
        };

        assert_eq!(
            signer(),
            [
                &[1][..],
                &0u64.to_be_bytes(),
                &[0, 0, 0, 64],
                &from_hex(SIGNATURE_PRIVATE_KEY),
                &from_hex(SIGNATURE_PUBLIC_KEY),
            ]
            .concat()
        );

        let peer_uuid = "fedcba98-7654-4321-8fed-cba987654321";
        let other_peer_uuid = "01234567-89ab-4cde-8f01-23456789abcd";

        client
            .pin_identity(peer_uuid.to_string(), b"a peer's key".to_vec())
            .unwrap();
        client
            .pin_identity(other_peer_uuid.to_string(), b"key".to_vec())
            .unwrap();

        let map = store
            .get(MlsNamespace::IdentityPin, PIN_MAP_KEY.to_vec())
            .unwrap()
            .unwrap();

        assert_eq!(
            open_sealed(&key, 4, PIN_MAP_KEY, &map),
            [
                &[1][..],
                &2u64.to_be_bytes(),
                &2u32.to_be_bytes(),
                other_peer_uuid.as_bytes(),
                &3u32.to_be_bytes(),
                b"key",
                peer_uuid.as_bytes(),
                &12u32.to_be_bytes(),
                b"a peer's key",
            ]
            .concat()
        );
        assert_eq!(
            store.keys(MlsNamespace::IdentityPin).unwrap(),
            [PIN_MAP_KEY.to_vec()]
        );
        assert_eq!(signer()[..9], [&[1][..], &2u64.to_be_bytes()].concat());
    }

    #[test]
    fn test_concurrent_removals_of_a_departed_member_converge_on_server_order() {
        // Carol has left, and Alice, the creator, and Bob both commit her
        // removal in the same epoch, neither having seen the other's.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let groups = establish_group(&alice, &[&bob, &carol]);
        let (alice_group, bob_group) = (&groups[0], &groups[1]);

        let policy = commit_policy(&alice.uuid, &[&carol.uuid]);
        let epoch_before = alice_group.epoch().unwrap();

        let alice_commit = alice_group
            .remove_members(vec![carol.uuid.clone()])
            .unwrap();
        let bob_commit = bob_group.remove_members(vec![carol.uuid.clone()]).unwrap();

        // The server stores Bob's, which came first, so Bob's wins for
        // everyone.
        assert!(matches!(
            alice_group
                .process_incoming_message(bob_commit, policy.clone())
                .unwrap(),
            ProcessedMessage::Commit { committer_user_uuid, .. }
                if committer_user_uuid == Some(bob.uuid.clone())
        ));

        // Applying the winning commit discards Alice's, which simply never
        // happened, and removed nobody Bob's did not.
        assert!(!alice_group.has_pending_commit().unwrap());

        accept(bob_group);

        assert_eq!(alice_group.epoch().unwrap(), epoch_before + 1);
        assert_eq!(bob_group.epoch().unwrap(), epoch_before + 1);

        let mut expected = uuids(&[&alice, &bob]);
        expected.sort();

        assert_eq!(member_uuids(alice_group), expected);
        assert_eq!(member_uuids(bob_group), expected);

        // Bob rejects Alice's now-stale commit rather than forking.
        assert!(
            bob_group
                .process_incoming_message(alice_commit, policy.clone())
                .is_err()
        );

        // The group is still usable by both.
        let ciphertext = bob_group
            .encrypt_application_message(b"still working".to_vec())
            .unwrap();

        assert!(matches!(
            alice_group
                .process_incoming_message(ciphertext, policy)
                .unwrap(),
            ProcessedMessage::ApplicationMessage { .. }
        ));
    }

    #[test]
    fn test_a_member_deleting_their_account_is_removed_by_another_members_commit_not_by_their_proposal()
     {
        // Carol is deleting her account, and proposes her own removal, which
        // members holding to a commit policy refuse. Once she has departed,
        // Bob, a member, commits her removal while Alice, the creator, is
        // away.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let groups = establish_group(&alice, &[&bob, &carol]);
        let (alice_group, bob_group, carol_group) = (&groups[0], &groups[1], &groups[2]);

        let policy = commit_policy(&alice.uuid, &[&carol.uuid]);

        let proposal = carol_group.propose_self_remove().unwrap();

        for group in [alice_group, bob_group] {
            assert!(matches!(
                group
                    .process_incoming_message(proposal.clone(), policy.clone())
                    .unwrap_err(),
                MlsError::UnauthorizedChange
            ));
        }

        let removal = bob_group.remove_members(vec![carol.uuid.clone()]).unwrap();

        assert!(matches!(
            alice_group
                .process_incoming_message(removal, policy)
                .unwrap(),
            ProcessedMessage::Commit { committer_user_uuid, .. }
                if committer_user_uuid == Some(bob.uuid.clone())
        ));

        accept(bob_group);

        let mut expected = uuids(&[&alice, &bob]);
        expected.sort();

        assert_eq!(member_uuids(alice_group), expected);
        assert_eq!(member_uuids(bob_group), expected);
    }

    /// Every group and key package a client stores is of the core's one
    /// suite, mls-rs's hybrid 65100, so a core speaking another would leave
    /// them all unusable.
    #[test]
    fn test_the_cipher_suite_is_mls_rs_hybrid_65100() {
        assert_eq!(u16::from(CIPHER_SUITE), 65100);
    }

    /// Pins the keys a group is stored under: its id for its state, and for
    /// each epoch kept, the id's length, as two bytes big-endian, the id, then
    /// the epoch, as eight. Changing either leaves every group stored so far
    /// where nothing looks for it.
    #[test]
    fn test_a_group_is_stored_under_known_keys() {
        let alice = TestUser::new();
        let bob = TestUser::new();

        let groups = establish_group(&alice, &[&bob]);
        let group_id = groups[0].mls_group_id().unwrap();

        for _ in 0..4 {
            groups[0].update().unwrap();
            accept(&groups[0]);
        }

        assert_eq!(group_id.len(), 32);

        let mut epoch_keys = alice.store.keys(MlsNamespace::GroupEpoch).unwrap();
        epoch_keys.sort();

        assert_eq!(
            epoch_keys,
            [2u64, 3, 4].map(|epoch| [&[0x00, 0x20][..], &group_id, &epoch.to_be_bytes()].concat())
        );

        assert_eq!(
            alice.store.keys(MlsNamespace::GroupState).unwrap(),
            [group_id]
        );
    }

    /// `user` on a device a log-out emptied, as the host opens it on signing
    /// back in: their signature key restored from the vault, and the pins the
    /// host kept put back, one for each of `pinned`. It holds no group.
    fn signed_back_in(user: &TestUser, pinned: &[&TestUser]) -> TestUser {
        let store = TestStore::new();

        let client = MlsClient::restore(
            user.uuid.clone(),
            SECRET.to_vec(),
            store.clone(),
            user.client.signature_private_key(),
            user.client.signature_public_key(),
        )
        .unwrap();

        for peer in pinned {
            client
                .pin_identity(peer.uuid.clone(), peer.client.signature_public_key())
                .unwrap();
        }

        TestUser {
            uuid: user.uuid.clone(),
            store,
            client,
        }
    }

    /// `user`'s rejoin of the group the DuckCount API holds under
    /// `group_uuid`, from the GroupInfo `member` exports, expecting the group
    /// in the epoch `member` is in, holding `others` besides `user`.
    fn rejoin_from(
        user: &TestUser,
        member: &MlsGroup,
        group_uuid: &str,
        others: &[&TestUser],
    ) -> Result<GroupRejoin, MlsError> {
        user.client.rejoin_group(
            member.rejoin_group_info().unwrap(),
            group_uuid.to_string(),
            member.epoch().unwrap(),
            0,
            uuids(others),
            Vec::new(),
            Vec::new(),
        )
    }

    #[test]
    fn test_a_members_resync_the_server_stored_with_departed_members_is_refused() {
        // Carol's own resync, which the server stored with departed members:
        // none of them is removed by it.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_uuid = new_group_uuid();
        let groups = establish_group_as(&group_uuid, &alice, &[&bob, &carol]);
        let (alice_group, bob_group) = (&groups[0], &groups[1]);

        let carol_back = signed_back_in(&carol, &[&alice, &bob]);
        let rejoin = rejoin_from(&carol_back, alice_group, &group_uuid, &[&alice, &bob]).unwrap();

        let before = bob.store.records();

        let error = bob_group
            .process_incoming_message(
                rejoin.commit.clone(),
                commit_policy(&alice.uuid, &[&carol.uuid]),
            )
            .unwrap_err();

        assert!(matches!(error, MlsError::UnauthorizedChange));
        assert_eq!(bob.store.records(), before);

        // Stored with none, it is taken.
        assert!(matches!(
            bob_group
                .process_incoming_message(rejoin.commit, created_by(&alice))
                .unwrap(),
            ProcessedMessage::Commit { committer_user_uuid, .. }
                if committer_user_uuid == Some(carol.uuid.clone())
        ));
    }

    /// A short label for a processed message, for assertion failures.
    fn other_kind(message: &ProcessedMessage) -> &'static str {
        match message {
            ProcessedMessage::ApplicationMessage { .. } => "application message",
            ProcessedMessage::Commit { .. } => "commit",
            ProcessedMessage::Proposal { .. } => "proposal",
            ProcessedMessage::Ignored => "ignored",
        }
    }

    /// A round trip through DuckCount's client of what it pins of a peer and
    /// shows of them: their key, and the safety number under DuckCount's
    /// fingerprint domain.
    #[test]
    fn test_a_client_pins_a_peer_and_shows_their_safety_number_under_duckcounts_domain() {
        let alice = TestUser::new();
        let bob = TestUser::new();

        assert_eq!(alice.client.user_uuid(), alice.uuid);
        assert_eq!(
            alice.client.pinned_signature_key(bob.uuid.clone()).unwrap(),
            None
        );
        assert_eq!(alice.client.safety_number(bob.uuid.clone()).unwrap(), None);

        alice
            .client
            .pin_identity(bob.uuid.clone(), bob.client.signature_public_key())
            .unwrap();

        assert_eq!(
            alice.client.pinned_signature_key(bob.uuid.clone()).unwrap(),
            Some(bob.client.signature_public_key())
        );
        assert_eq!(
            alice.client.safety_number(bob.uuid.clone()).unwrap(),
            Some(safety_number(
                FINGERPRINT_DOMAIN,
                &alice.uuid,
                &alice.client.signature_public_key(),
                &bob.uuid,
                &bob.client.signature_public_key(),
            ))
        );

        alice.client.clear_identity_pin(bob.uuid.clone()).unwrap();

        assert_eq!(
            alice.client.pinned_signature_key(bob.uuid.clone()).unwrap(),
            None
        );
    }

    /// Each of `members` as their UUID, fingerprint and signature key, in the
    /// order of their leaves.
    fn member_keys(members: Vec<MemberInfo>) -> Vec<(String, String, Vec<u8>)> {
        members
            .into_iter()
            .map(|member| (member.user_uuid, member.fingerprint, member.signature_key))
            .collect()
    }

    /// The signature key `members` hold for `user`.
    fn key_of(members: Vec<MemberInfo>, user: &TestUser) -> Vec<u8> {
        members
            .into_iter()
            .find(|member| member.user_uuid == user.uuid)
            .unwrap()
            .signature_key
    }

    #[test]
    fn test_inspecting_a_group_info_reads_its_members_as_the_group_holds_them() {
        // Carol, who holds the group, and Bob, signed back in with Alice
        // pinned, each read the GroupInfo Alice exports, storing nothing.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_uuid = new_group_uuid();
        let groups = establish_group_as(&group_uuid, &alice, &[&bob, &carol]);
        let alice_group = &groups[0];

        let group_info = alice_group.rejoin_group_info().unwrap();
        let bob_back = signed_back_in(&bob, &[&alice]);

        for reader in [&carol, &bob_back] {
            let before = reader.store.records();

            let contents = reader
                .client
                .inspect_group_info(group_info.clone(), group_uuid.clone(), Vec::new())
                .unwrap();

            assert_eq!(contents.mls_group_id, alice_group.mls_group_id().unwrap());
            assert_eq!(contents.epoch, alice_group.epoch().unwrap());
            assert_eq!(contents.signer_user_uuid, alice.uuid);
            assert!(contents.is_signer_pinned);
            assert_eq!(
                member_keys(contents.members),
                member_keys(alice_group.members().unwrap())
            );
            assert_eq!(reader.store.records(), before);
        }

        // Each member's fingerprint is DuckCount's.
        let bobs = carol
            .client
            .inspect_group_info(group_info.clone(), group_uuid.clone(), Vec::new())
            .unwrap()
            .members
            .into_iter()
            .find(|member| member.user_uuid == bob.uuid)
            .unwrap();

        assert_eq!(
            bobs.fingerprint,
            fingerprint(
                FINGERPRINT_DOMAIN,
                &bob.uuid,
                &bob.client.signature_public_key()
            )
        );

        // A stranger to the group reads it only once the host vouches for its
        // signer, as unpinned.
        let stranger = TestUser::new();

        assert!(matches!(
            stranger
                .client
                .inspect_group_info(group_info.clone(), group_uuid.clone(), Vec::new())
                .unwrap_err(),
            MlsError::UntrustedGroupInfo
        ));

        let vouched = stranger
            .client
            .inspect_group_info(
                group_info.clone(),
                group_uuid,
                vec![VouchedMember {
                    user_uuid: alice.uuid.clone(),
                    signature_key: alice.client.signature_public_key(),
                }],
            )
            .unwrap();

        assert!(!vouched.is_signer_pinned);
        assert_eq!(
            member_keys(vouched.members),
            member_keys(alice_group.members().unwrap())
        );

        // Nor is it read as another group's.
        assert!(matches!(
            carol
                .client
                .inspect_group_info(group_info, new_group_uuid(), Vec::new())
                .unwrap_err(),
            MlsError::UnexpectedGroupId
        ));
    }

    #[test]
    fn test_the_safety_number_for_the_key_a_group_holds_is_the_one_its_holder_shows() {
        // Alice's device shows, under the key her group holds for Bob, the
        // digits his shows, whatever she pinned for him: nothing, or another
        // key, under which her safety number with him differs.
        let alice = TestUser::new();
        let bob = TestUser::new();

        let groups = establish_group(&alice, &[&bob]);
        let group_key = key_of(groups[0].members().unwrap(), &bob);

        alice.client.clear_identity_pin(bob.uuid.clone()).unwrap();

        let for_group_key = alice
            .client
            .safety_number_for_key(bob.uuid.clone(), group_key.clone())
            .unwrap();

        assert_eq!(alice.client.safety_number(bob.uuid.clone()).unwrap(), None);
        assert_eq!(
            bob.client.safety_number(alice.uuid.clone()).unwrap(),
            Some(for_group_key.clone())
        );

        let other_key = TestUser::new().client.signature_public_key();

        alice
            .client
            .pin_identity(bob.uuid.clone(), other_key.clone())
            .unwrap();

        assert_eq!(
            alice
                .client
                .safety_number_for_key(bob.uuid.clone(), group_key.clone())
                .unwrap(),
            for_group_key
        );
        assert_ne!(
            alice.client.safety_number(bob.uuid.clone()).unwrap(),
            Some(for_group_key)
        );
        assert_eq!(
            alice.client.safety_number(bob.uuid.clone()).unwrap(),
            Some(
                alice
                    .client
                    .safety_number_for_key(bob.uuid.clone(), other_key)
                    .unwrap()
            )
        );

        assert!(matches!(
            alice
                .client
                .safety_number_for_key(bob.uuid.replace('-', ""), group_key)
                .unwrap_err(),
            MlsError::InvalidCredential
        ));
    }

    #[test]
    fn test_a_key_change_alert_verified_is_settled_by_pinning_the_key_again_and_rejoining() {
        // Alice, the creator, pinned another key for Bob than the one their
        // group holds for him: she refuses his update, naming him, which
        // Carol takes. Bob's device shows the safety number hers does under
        // the group's key, so the key is his: she pins it again, deletes the
        // group, and rejoins it from the GroupInfo Carol exports.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_uuid = new_group_uuid();
        let groups = establish_group_as(&group_uuid, &alice, &[&bob, &carol]);
        let (alice_group, bob_group, carol_group) = (&groups[0], &groups[1], &groups[2]);

        alice.client.clear_identity_pin(bob.uuid.clone()).unwrap();
        alice
            .client
            .pin_identity(
                bob.uuid.clone(),
                TestUser::new().client.signature_public_key(),
            )
            .unwrap();

        let floor = alice_group.epoch().unwrap();
        let update = bob_group.update().unwrap();

        assert!(matches!(
            alice_group
                .process_incoming_message(update.clone(), created_by(&alice))
                .unwrap_err(),
            MlsError::IdentityKeyMismatch(uuid) if uuid == bob.uuid
        ));
        assert!(matches!(
            carol_group
                .process_incoming_message(update, created_by(&alice))
                .unwrap(),
            ProcessedMessage::Commit { committer_user_uuid, .. }
                if committer_user_uuid == Some(bob.uuid.clone())
        ));

        accept(bob_group);

        // The key Alice's group holds for Bob, which differs from her pin, and
        // which the GroupInfo Carol signs of the epoch his update makes holds
        // too.
        let group_key = key_of(alice_group.members().unwrap(), &bob);
        assert_ne!(
            alice.client.pinned_signature_key(bob.uuid.clone()).unwrap(),
            Some(group_key.clone())
        );

        let group_info = carol_group.rejoin_group_info().unwrap();

        let contents = alice
            .client
            .inspect_group_info(group_info.clone(), group_uuid.clone(), Vec::new())
            .unwrap();

        assert_eq!(contents.epoch, alice_group.epoch().unwrap() + 1);
        assert_eq!(contents.signer_user_uuid, carol.uuid);
        assert_eq!(key_of(contents.members, &bob), group_key);

        assert_eq!(
            bob.client.safety_number(alice.uuid.clone()).unwrap(),
            Some(
                alice
                    .client
                    .safety_number_for_key(bob.uuid.clone(), group_key.clone())
                    .unwrap()
            )
        );

        let rejoin_from_carol = |user: &TestUser| {
            user.client.rejoin_group(
                group_info.clone(),
                group_uuid.clone(),
                floor + 1,
                floor + 1,
                uuids(&[&bob, &carol]),
                Vec::new(),
                Vec::new(),
            )
        };

        // Rejoined before the key is pinned again, the group is refused.
        assert!(matches!(
            rejoin_from_carol(&copy_of(&alice)).unwrap_err(),
            MlsError::IdentityKeyMismatch(uuid) if uuid == bob.uuid
        ));

        alice.client.clear_identity_pin(bob.uuid.clone()).unwrap();
        alice
            .client
            .pin_identity(bob.uuid.clone(), group_key)
            .unwrap();

        assert_eq!(
            alice.client.safety_number(bob.uuid.clone()).unwrap(),
            bob.client.safety_number(alice.uuid.clone()).unwrap()
        );

        alice
            .client
            .delete_group(alice_group.mls_group_id().unwrap())
            .unwrap();

        let rejoin = rejoin_from_carol(&alice).unwrap();

        assert!(rejoin.is_signer_pinned);

        for group in [carol_group, bob_group] {
            assert!(matches!(
                group
                    .process_incoming_message(rejoin.commit.clone(), created_by(&alice))
                    .unwrap(),
                ProcessedMessage::Commit { committer_user_uuid, removed_self: false, .. }
                    if committer_user_uuid == Some(alice.uuid.clone())
            ));
        }

        let alice_group = alice.client.load_group(rejoin.mls_group_id).unwrap();

        assert_eq!(alice_group.epoch().unwrap(), floor + 2);
        assert_eq!(
            alice_group.content_key(group_uuid.clone()).unwrap(),
            carol_group.content_key(group_uuid).unwrap()
        );

        // Bob's messages are read as from a pinned sender again.
        let message = bob_group
            .encrypt_application_message(b"hello".to_vec())
            .unwrap();

        assert!(matches!(
            alice_group
                .process_incoming_message(message, created_by(&alice))
                .unwrap(),
            ProcessedMessage::ApplicationMessage { sender_user_uuid, is_sender_pinned: true, .. }
                if sender_user_uuid == bob.uuid
        ));
        assert!(reads(&alice_group, carol_group, created_by(&alice)));
    }

    #[test]
    fn test_a_key_change_alert_on_a_member_seated_is_verified_from_a_group_info_of_its_epoch() {
        // Carol pinned another key for Dave than the one Alice, the creator,
        // seats him under: she refuses Alice's Commit, naming him, which Bob
        // takes. Her tree lacks Dave, so she reads his key from a GroupInfo of
        // the epoch the Commit makes that Bob signs, a GroupInfo of the epoch
        // before failing her checks, verifies it, pins it again and rejoins.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();
        let dave = TestUser::new();

        let group_uuid = new_group_uuid();
        let groups = establish_group_as(&group_uuid, &alice, &[&bob, &carol]);
        let (alice_group, bob_group, carol_group) = (&groups[0], &groups[1], &groups[2]);

        carol
            .client
            .pin_identity(
                dave.uuid.clone(),
                TestUser::new().client.signature_public_key(),
            )
            .unwrap();

        let stale_group_info = bob_group.rejoin_group_info().unwrap();
        let addition = alice_group
            .add_members(vec![dave.invitation()], None)
            .unwrap();
        accept(alice_group);

        assert!(matches!(
            carol_group
                .process_incoming_message(addition.commit.clone(), created_by(&alice))
                .unwrap_err(),
            MlsError::IdentityKeyMismatch(uuid) if uuid == dave.uuid
        ));
        bob_group
            .process_incoming_message(addition.commit, created_by(&alice))
            .unwrap();

        dave.client
            .join_group(
                addition.welcome,
                Some(group_uuid.clone()),
                uuids(&[&alice, &bob, &carol]),
                true,
            )
            .unwrap();

        let carol_members = member_uuids(carol_group);
        assert!(!carol_members.contains(&dave.uuid));

        let epoch = carol_group.epoch().unwrap();
        let read = |group_info: Vec<u8>| {
            carol
                .client
                .inspect_group_info(group_info, group_uuid.clone(), Vec::new())
                .unwrap()
        };
        let passes_checks = |contents: &GroupInfoContents| {
            contents.epoch == epoch + 1
                && contents.signer_user_uuid != dave.uuid
                && carol_members.contains(&contents.signer_user_uuid)
        };

        assert!(!passes_checks(&read(stale_group_info)));

        let group_info = bob_group.rejoin_group_info().unwrap();
        let contents = read(group_info.clone());

        assert!(passes_checks(&contents));

        let group_key = key_of(contents.members, &dave);

        assert_eq!(group_key, dave.client.signature_public_key());
        assert_eq!(
            dave.client.safety_number(carol.uuid.clone()).unwrap(),
            Some(
                carol
                    .client
                    .safety_number_for_key(dave.uuid.clone(), group_key.clone())
                    .unwrap()
            )
        );

        carol.client.clear_identity_pin(dave.uuid.clone()).unwrap();
        carol
            .client
            .pin_identity(dave.uuid.clone(), group_key)
            .unwrap();
        carol
            .client
            .delete_group(carol_group.mls_group_id().unwrap())
            .unwrap();

        let rejoin = carol
            .client
            .rejoin_group(
                group_info,
                group_uuid.clone(),
                epoch + 1,
                epoch + 1,
                uuids(&[&alice, &bob, &dave]),
                Vec::new(),
                Vec::new(),
            )
            .unwrap();

        for group in [alice_group, bob_group] {
            assert!(matches!(
                group
                    .process_incoming_message(rejoin.commit.clone(), created_by(&alice))
                    .unwrap(),
                ProcessedMessage::Commit { committer_user_uuid, .. }
                    if committer_user_uuid == Some(carol.uuid.clone())
            ));
        }

        let carol_group = carol.client.load_group(rejoin.mls_group_id).unwrap();

        assert_eq!(
            carol_group.content_key(group_uuid.clone()).unwrap(),
            alice_group.content_key(group_uuid).unwrap()
        );
    }

    #[test]
    fn test_a_key_change_alert_on_a_member_added_back_rejoins_no_longer_counting_them_removed() {
        // Dave's new install holds another key. Alice, the creator, removes
        // his old leaf, which Carol's device takes, and seats him again under
        // the new key, which Alice and Bob have verified. Carol refuses that
        // Commit, naming him, verifies his key from Bob's GroupInfo of the
        // epoch it makes, and rejoins once she no longer counts him removed,
        // while a GroupInfo his old leaf signs stays refused.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();
        let dave = TestUser::new();

        let group_uuid = new_group_uuid();
        let groups = establish_group_as(&group_uuid, &alice, &[&bob, &carol, &dave]);
        let (alice_group, bob_group, carol_group, old_dave_group) =
            (&groups[0], &groups[1], &groups[2], &groups[3]);

        let removal = alice_group.remove_members(vec![dave.uuid.clone()]).unwrap();
        accept(alice_group);

        for group in [bob_group, carol_group] {
            group
                .process_incoming_message(removal.clone(), created_by(&alice))
                .unwrap();
        }

        assert!(!member_uuids(carol_group).contains(&dave.uuid));

        let store = TestStore::new();
        let new_dave = TestUser {
            uuid: dave.uuid.clone(),
            client: MlsClient::new(dave.uuid.clone(), SECRET.to_vec(), store.clone()).unwrap(),
            store,
        };
        let new_key = new_dave.client.signature_public_key();

        assert_ne!(new_key, dave.client.signature_public_key());

        for user in [&alice, &bob] {
            user.client.clear_identity_pin(dave.uuid.clone()).unwrap();
            user.client
                .pin_identity(dave.uuid.clone(), new_key.clone())
                .unwrap();
        }

        let addition = alice_group
            .add_members(vec![new_dave.invitation()], None)
            .unwrap();
        accept(alice_group);

        assert!(matches!(
            carol_group
                .process_incoming_message(addition.commit.clone(), created_by(&alice))
                .unwrap_err(),
            MlsError::IdentityKeyMismatch(uuid) if uuid == dave.uuid
        ));
        bob_group
            .process_incoming_message(addition.commit, created_by(&alice))
            .unwrap();

        new_dave
            .client
            .join_group(
                addition.welcome,
                Some(group_uuid.clone()),
                uuids(&[&alice, &bob, &carol]),
                true,
            )
            .unwrap();

        let epoch = carol_group.epoch().unwrap();
        let group_info = bob_group.rejoin_group_info().unwrap();
        let contents = carol
            .client
            .inspect_group_info(group_info.clone(), group_uuid.clone(), Vec::new())
            .unwrap();

        assert_eq!(contents.epoch, epoch + 1);
        assert_eq!(contents.signer_user_uuid, bob.uuid);
        assert!(member_uuids(carol_group).contains(&contents.signer_user_uuid));

        let group_key = key_of(contents.members, &dave);

        assert_eq!(group_key, new_key);
        assert_eq!(
            new_dave.client.safety_number(carol.uuid.clone()).unwrap(),
            Some(
                carol
                    .client
                    .safety_number_for_key(dave.uuid.clone(), group_key.clone())
                    .unwrap()
            )
        );

        carol.client.clear_identity_pin(dave.uuid.clone()).unwrap();
        carol
            .client
            .pin_identity(dave.uuid.clone(), group_key)
            .unwrap();
        carol
            .client
            .delete_group(carol_group.mls_group_id().unwrap())
            .unwrap();

        // Dave's old leaf, cut off at the removal, takes its own branch to
        // the epoch the addition makes and signs a GroupInfo there.
        for _ in 0..2 {
            old_dave_group.update().unwrap();
            accept(old_dave_group);
        }

        let forged_group_info = old_dave_group.rejoin_group_info().unwrap();

        let rejoin = |group_info: &[u8], removed_members: Vec<String>| {
            carol.client.rejoin_group(
                group_info.to_vec(),
                group_uuid.clone(),
                epoch + 1,
                epoch + 1,
                uuids(&[&alice, &bob, &dave]),
                removed_members,
                Vec::new(),
            )
        };

        assert!(matches!(
            rejoin(&group_info, vec![dave.uuid.clone()]).unwrap_err(),
            MlsError::UnexpectedMembers
        ));
        assert!(matches!(
            rejoin(&forged_group_info, Vec::new()).unwrap_err(),
            MlsError::UntrustedGroupInfo
        ));

        let rejoined = rejoin(&group_info, Vec::new()).unwrap();

        for group in [alice_group, bob_group] {
            assert!(matches!(
                group
                    .process_incoming_message(rejoined.commit.clone(), created_by(&alice))
                    .unwrap(),
                ProcessedMessage::Commit { committer_user_uuid, .. }
                    if committer_user_uuid == Some(carol.uuid.clone())
            ));
        }

        let carol_group = carol.client.load_group(rejoined.mls_group_id).unwrap();

        assert_eq!(carol_group.epoch().unwrap(), alice_group.epoch().unwrap());
        assert_eq!(
            carol_group.content_key(group_uuid.clone()).unwrap(),
            alice_group.content_key(group_uuid).unwrap()
        );
    }

    #[test]
    fn test_a_commit_refused_for_a_key_verified_since_is_taken_when_read_again() {
        // Carol pinned other keys for Dave and Bob than the ones Alice seats
        // Dave under and Bob's leaf holds. She refuses Alice's addition of
        // Dave, naming him, and Bob's update, naming him. Each is refused
        // again once she has pinned yet another key, and taken once she has
        // pinned the key it holds, as after verifying it through another
        // group: the addition even though the group has moved past the epoch
        // it makes, so that no key for Dave can be found.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();
        let dave = TestUser::new();

        let group_uuid = new_group_uuid();
        let groups = establish_group_as(&group_uuid, &alice, &[&bob, &carol]);
        let (alice_group, bob_group, carol_group) = (&groups[0], &groups[1], &groups[2]);
        let epoch = carol_group.epoch().unwrap();

        let other_key = || TestUser::new().client.signature_public_key();

        carol
            .client
            .pin_identity(dave.uuid.clone(), other_key())
            .unwrap();
        carol.client.clear_identity_pin(bob.uuid.clone()).unwrap();
        carol
            .client
            .pin_identity(bob.uuid.clone(), other_key())
            .unwrap();

        let addition = alice_group
            .add_members(vec![dave.invitation()], None)
            .unwrap();
        accept(alice_group);
        bob_group
            .process_incoming_message(addition.commit.clone(), created_by(&alice))
            .unwrap();

        let update = bob_group.update().unwrap();
        accept(bob_group);
        alice_group
            .process_incoming_message(update.clone(), created_by(&alice))
            .unwrap();

        // Carol's tree lacks Dave, and a GroupInfo of the epoch the addition
        // makes can no longer be exported: there is no key of his to read.
        let contents = carol
            .client
            .inspect_group_info(
                alice_group.rejoin_group_info().unwrap(),
                group_uuid.clone(),
                Vec::new(),
            )
            .unwrap();

        assert!(!member_uuids(carol_group).contains(&dave.uuid));
        assert_eq!(contents.epoch, epoch + 2);

        for (user, commit) in [(&dave, addition.commit), (&bob, update)] {
            for key in [other_key(), user.client.signature_public_key()] {
                let before = carol.store.records();

                assert!(matches!(
                    carol_group
                        .process_incoming_message(commit.clone(), created_by(&alice))
                        .unwrap_err(),
                    MlsError::IdentityKeyMismatch(uuid) if uuid == user.uuid
                ));
                assert_eq!(carol.store.records(), before);

                carol.client.clear_identity_pin(user.uuid.clone()).unwrap();
                carol.client.pin_identity(user.uuid.clone(), key).unwrap();
            }

            carol_group
                .process_incoming_message(commit, created_by(&alice))
                .unwrap();
        }

        assert_eq!(carol_group.epoch().unwrap(), epoch + 2);
        assert_eq!(carol_group.epoch().unwrap(), alice_group.epoch().unwrap());
        assert_eq!(
            carol_group.content_key(group_uuid.clone()).unwrap(),
            alice_group.content_key(group_uuid).unwrap()
        );
    }

    /// A round trip through DuckCount's groups of what a member joined
    /// pinning nobody verifies, pins and reads.
    #[test]
    fn test_a_member_joined_pinning_nobody_verifies_pins_and_reads_the_others() {
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_uuid = new_group_uuid();

        let creation = alice
            .client
            .create_group(
                Some(group_uuid.clone()),
                vec![bob.invitation(), carol.invitation()],
                None,
            )
            .unwrap();

        let joined = bob
            .client
            .join_group(
                creation.welcome,
                Some(group_uuid),
                uuids(&[&alice, &carol]),
                false,
            )
            .unwrap();

        let alice_group = alice.client.load_group(creation.mls_group_id).unwrap();
        let bob_group = bob.client.load_group(joined.mls_group_id).unwrap();

        bob_group.verify_members(uuids(&[&alice, &carol])).unwrap();

        assert_eq!(
            bob.client.pinned_signature_key(alice.uuid.clone()).unwrap(),
            None
        );

        bob_group.pin_member(alice.uuid.clone()).unwrap();

        assert_eq!(
            bob.client.pinned_signature_key(alice.uuid.clone()).unwrap(),
            Some(alice.client.signature_public_key())
        );
        assert_eq!(
            bob.client.pinned_signature_key(carol.uuid.clone()).unwrap(),
            None
        );

        bob_group.pin_members(uuids(&[&alice, &carol])).unwrap();

        assert_eq!(
            bob.client.pinned_signature_key(carol.uuid.clone()).unwrap(),
            Some(carol.client.signature_public_key())
        );

        let message = alice_group
            .encrypt_application_message(b"hello".to_vec())
            .unwrap();

        let read = bob_group.read_application_message(message).unwrap();

        assert_eq!(read.sender_user_uuid, alice.uuid);
        assert_eq!(read.payload, b"hello".to_vec());
        assert!(read.is_sender_pinned);
    }

    /// Joins `inviter`'s new group with `joiner` as a contact request is
    /// opened: expecting the inviter, and pinning nobody.
    fn open_request(inviter: &TestUser, joiner: &TestUser) -> (Arc<MlsGroup>, Arc<MlsGroup>) {
        let creation = inviter
            .client
            .create_group(None, vec![joiner.invitation()], None)
            .unwrap();

        let group_id = joiner
            .client
            .join_group(creation.welcome, None, uuids(&[inviter]), false)
            .unwrap();

        (
            inviter.client.load_group(creation.mls_group_id).unwrap(),
            joiner.client.load_group(group_id.mls_group_id).unwrap(),
        )
    }

    /// Creates a group the DuckCount API holds, owned by `creator`, holding
    /// `joiner` and `others`, and joins `joiner` to it as a host joins a group
    /// it was added to: pinning nobody.
    ///
    /// Returns the creator's group and the joiner's.
    fn join_group_pinning_nobody(
        creator: &TestUser,
        joiner: &TestUser,
        others: &[&TestUser],
    ) -> (Arc<MlsGroup>, Arc<MlsGroup>) {
        let group_uuid = new_group_uuid();

        let creation = creator
            .client
            .create_group(
                Some(group_uuid.clone()),
                std::iter::once(joiner)
                    .chain(others.iter().copied())
                    .map(|user| user.invitation())
                    .collect(),
                None,
            )
            .unwrap();

        let members = std::iter::once(creator)
            .chain(others.iter().copied())
            .collect::<Vec<_>>();

        let group_id = joiner
            .client
            .join_group(creation.welcome, Some(group_uuid), uuids(&members), false)
            .unwrap();

        (
            creator.client.load_group(creation.mls_group_id).unwrap(),
            joiner.client.load_group(group_id.mls_group_id).unwrap(),
        )
    }

    /// A key package of a client of somebody else's making claiming to be
    /// `user`, as a server substituting one would serve for them.
    fn substituted_invitation(user: &TestUser) -> InviteeKeyPackage {
        let impostor =
            MlsClient::new(user.uuid.clone(), SECRET.to_vec(), TestStore::new()).unwrap();

        assert_ne!(
            impostor.signature_public_key(),
            user.client.signature_public_key()
        );

        InviteeKeyPackage {
            user_uuid: user.uuid.clone(),
            key_package: impostor
                .generate_key_packages(1)
                .unwrap()
                .one_time_key_packages
                .remove(0),
        }
    }

    #[test]
    fn test_a_contact_request_to_a_member_pinned_from_the_group_is_made_from_their_key_package() {
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let (_, bob_group) = join_group_pinning_nobody(&alice, &bob, &[&carol]);

        bob_group.pin_member(carol.uuid.clone()).unwrap();

        let request = bob
            .client
            .create_group(None, vec![carol.invitation()], None)
            .unwrap();

        // And Carol opens it as any other request.
        carol
            .client
            .join_group(request.welcome, None, uuids(&[&bob]), false)
            .unwrap();

        assert_eq!(
            bob.client.pinned_signature_key(carol.uuid.clone()).unwrap(),
            Some(carol.client.signature_public_key())
        );
    }

    #[test]
    fn test_a_contact_request_to_a_member_pinned_from_the_group_refuses_anybody_else_s_key_package()
    {
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let (_, bob_group) = join_group_pinning_nobody(&alice, &bob, &[&carol]);

        bob_group.pin_member(carol.uuid.clone()).unwrap();

        let error = bob
            .client
            .create_group(None, vec![substituted_invitation(&carol)], None)
            .expect_err("a key package not of the key Carol holds in the group must be refused");

        assert!(matches!(error, MlsError::IdentityKeyMismatch(uuid) if uuid == carol.uuid));

        assert_eq!(
            bob.client.pinned_signature_key(carol.uuid.clone()).unwrap(),
            Some(carol.client.signature_public_key()),
            "the key from the group stays pinned"
        );
    }

    /// Whether `receiver` reads a message from `sender` as signed with the key
    /// pinned for them.
    fn reads_as_pinned(sender: &MlsGroup, receiver: &MlsGroup) -> bool {
        let message = sender
            .encrypt_application_message(b"hello".to_vec())
            .unwrap();

        receiver
            .read_application_message(message)
            .unwrap()
            .is_sender_pinned
    }

    #[test]
    fn test_a_request_is_read_as_unpinned_until_its_sender_is_pinned() {
        let alice = TestUser::new();
        let bob = TestUser::new();

        let (alice_group, bob_group) = open_request(&alice, &bob);

        assert!(!reads_as_pinned(&alice_group, &bob_group));

        bob_group.pin_members(uuids(&[&alice])).unwrap();

        assert!(reads_as_pinned(&alice_group, &bob_group));

        // The answer, read by the requester, who pinned Bob when inviting him.
        assert!(reads_as_pinned(&bob_group, &alice_group));
    }

    /// Whether `reader` reads the application message `sender` sends now in
    /// the channel they share.
    fn channel_reads(sender: &MlsGroup, reader: &MlsGroup) -> bool {
        let message = sender
            .encrypt_application_message(b"read on".to_vec())
            .unwrap();

        reader
            .process_channel_message(message)
            .is_ok_and(|processed| {
                matches!(processed, ProcessedMessage::ApplicationMessage { payload, .. }
                    if payload == b"read on")
            })
    }

    /// `user`'s resync of their own leaf in the group `member` holds, from the
    /// GroupInfo `member` exports, under `user`'s signature key, as a plain
    /// mls-rs client builds it: what [`MlsClient::rejoin_group`] builds for a
    /// group the DuckCount API holds.
    fn resync_of(user: &TestUser, member: &MlsGroup) -> Vec<u8> {
        let group_info = MlsMessage::from_bytes(&member.rejoin_group_info().unwrap()).unwrap();

        let own_index = group_info
            .as_group_info()
            .unwrap()
            .extensions()
            .get_as::<RatchetTreeExt>()
            .unwrap()
            .unwrap()
            .tree_data
            .roster()
            .members_iter()
            .find(|leaf| {
                leaf.signing_identity
                    .credential
                    .as_basic()
                    .unwrap()
                    .identifier
                    == user.uuid.as_bytes()
            })
            .unwrap()
            .index;

        let client = Client::builder()
            .group_state_storage(InMemoryGroupStateStorage::new())
            .identity_provider(BasicIdentityProvider)
            .crypto_provider(crypto_provider())
            .mls_rules(mls_rules())
            .signing_identity(
                SigningIdentity::new(
                    BasicCredential::new(user.uuid.clone().into_bytes()).into_credential(),
                    user.client.signature_public_key().into(),
                ),
                SignatureSecretKey::from(user.client.signature_private_key()),
                CIPHER_SUITE,
            )
            .build();

        let (_, commit) = client
            .external_commit_builder()
            .unwrap()
            .with_removal(own_index)
            .build(group_info)
            .unwrap();

        commit.to_bytes().unwrap()
    }

    #[test]
    fn test_a_channel_takes_each_members_update_and_no_other_commit() {
        // Alice and Bob share a channel, which takes each one's update of
        // their own leaf, and refuses her addition of somebody, her removal of
        // Bob, Bob's resync and any Proposal, storing nothing. A copy of Bob's
        // state reads on through Alice's update, which heals her alone, and
        // reads nothing once Bob's own is taken.
        let alice = TestUser::new();
        let bob = TestUser::new();

        let (alice_channel, bob_channel) = open_request(&alice, &bob);
        bob_channel.pin_members(uuids(&[&alice])).unwrap();

        let channel_id = bob_channel.mls_group_id().unwrap();
        let bob_copy = copy_of(&bob);
        let copy_channel = bob_copy.client.load_group(channel_id.clone()).unwrap();

        let addition = alice_channel
            .add_members(stranger_invitations(1), None)
            .unwrap()
            .commit;
        alice_channel.clear_pending_commit().unwrap();

        let removal = alice_channel
            .remove_members(vec![bob.uuid.clone()])
            .unwrap();
        alice_channel.clear_pending_commit().unwrap();

        let proposal = copy_of(&alice)
            .client
            .load_group(channel_id.clone())
            .unwrap()
            .propose_self_remove()
            .unwrap();

        let epoch = bob_channel.epoch().unwrap();
        let before = bob.store.records();

        for (attempt, refused) in [
            ("an addition", addition),
            ("a removal", removal),
            ("a proposal", proposal),
        ] {
            assert!(
                matches!(
                    bob_channel.process_channel_message(refused).unwrap_err(),
                    MlsError::UnauthorizedChange
                ),
                "{attempt} must be refused"
            );
        }

        assert_eq!(bob.store.records(), before);
        assert_eq!(bob_channel.epoch().unwrap(), epoch);

        // Bob's resync, which a member holding to a commit policy takes, is
        // refused too.
        let resync = resync_of(&bob, &alice_channel);
        let before = alice.store.records();

        assert!(matches!(
            alice_channel
                .process_channel_message(resync.clone())
                .unwrap_err(),
            MlsError::UnauthorizedChange
        ));
        assert_eq!(alice.store.records(), before);

        assert!(matches!(
            copy_of(&alice)
                .client
                .load_group(channel_id.clone())
                .unwrap()
                .process_incoming_message(resync, created_by(&alice))
                .unwrap(),
            ProcessedMessage::Commit { committer_user_uuid, .. }
                if committer_user_uuid == Some(bob.uuid.clone())
        ));

        // Alice's update, which reading application messages alone refuses.
        let alices = alice_channel.update().unwrap();

        assert!(matches!(
            bob_channel
                .read_application_message(alices.clone())
                .unwrap_err(),
            MlsError::InvalidMessage
        ));

        accept(&alice_channel);

        for channel in [&bob_channel, &copy_channel] {
            assert!(matches!(
                channel.process_channel_message(alices.clone()).unwrap(),
                ProcessedMessage::Commit { committer_user_uuid, epoch: taken, removed_self: false }
                    if committer_user_uuid == Some(alice.uuid.clone()) && taken == epoch + 1
            ));
        }

        assert!(channel_reads(&alice_channel, &bob_channel));
        assert!(channel_reads(&alice_channel, &copy_channel));

        // Bob's update.
        let bobs = bob_channel.update().unwrap();

        assert!(matches!(
            alice_channel
                .read_application_message(bobs.clone())
                .unwrap_err(),
            MlsError::InvalidMessage
        ));
        assert!(matches!(
            alice_channel.process_channel_message(bobs.clone()).unwrap(),
            ProcessedMessage::Commit { committer_user_uuid, epoch: taken, removed_self: false }
                if committer_user_uuid == Some(bob.uuid.clone()) && taken == epoch + 2
        ));

        accept(&bob_channel);

        assert_eq!(bob_channel.epoch().unwrap(), epoch + 2);
        assert_eq!(member_uuids(&alice_channel), member_uuids(&bob_channel));
        assert!(channel_reads(&alice_channel, &bob_channel));
        assert!(channel_reads(&bob_channel, &alice_channel));

        assert!(copy_channel.process_channel_message(bobs).is_err());
        assert!(!channel_reads(&alice_channel, &copy_channel));
    }

    #[test]
    fn test_a_channel_refuses_the_update_of_a_peer_pinned_under_another_key() {
        // Alice pinned Bob as she invited him, then another key for him.
        let alice = TestUser::new();
        let bob = TestUser::new();

        let (alice_channel, bob_channel) = open_request(&alice, &bob);

        alice.client.clear_identity_pin(bob.uuid.clone()).unwrap();
        alice
            .client
            .pin_identity(
                bob.uuid.clone(),
                TestUser::new().client.signature_public_key(),
            )
            .unwrap();

        let epoch = alice_channel.epoch().unwrap();
        let update = bob_channel.update().unwrap();
        let before = alice.store.records();

        assert!(matches!(
            alice_channel.process_channel_message(update).unwrap_err(),
            MlsError::IdentityKeyMismatch(uuid) if uuid == bob.uuid
        ));
        assert_eq!(alice.store.records(), before);
        assert_eq!(alice_channel.epoch().unwrap(), epoch);
    }

    #[test]
    fn test_a_channel_update_refused_for_a_key_verified_since_is_taken_when_read_again() {
        // Alice refuses Bob's update under another key she pinned for him,
        // then pins the key the channel holds for him, as after verifying it:
        // the channel, kept, takes the update read again and what follows it.
        let alice = TestUser::new();
        let bob = TestUser::new();

        let (alice_channel, bob_channel) = open_request(&alice, &bob);

        alice.client.clear_identity_pin(bob.uuid.clone()).unwrap();
        alice
            .client
            .pin_identity(
                bob.uuid.clone(),
                TestUser::new().client.signature_public_key(),
            )
            .unwrap();

        let epoch = alice_channel.epoch().unwrap();
        let update = bob_channel.update().unwrap();
        accept(&bob_channel);

        assert!(matches!(
            alice_channel
                .process_channel_message(update.clone())
                .unwrap_err(),
            MlsError::IdentityKeyMismatch(uuid) if uuid == bob.uuid
        ));

        let key = alice_channel
            .members()
            .unwrap()
            .into_iter()
            .find(|member| member.user_uuid == bob.uuid)
            .unwrap()
            .signature_key;

        alice.client.clear_identity_pin(bob.uuid.clone()).unwrap();
        alice.client.pin_identity(bob.uuid.clone(), key).unwrap();

        assert!(matches!(
            alice_channel.process_channel_message(update).unwrap(),
            ProcessedMessage::Commit { committer_user_uuid, epoch: taken, removed_self: false }
                if committer_user_uuid == Some(bob.uuid.clone()) && taken == epoch + 1
        ));
        assert!(channel_reads(&bob_channel, &alice_channel));
        assert!(channel_reads(&alice_channel, &bob_channel));
    }

    #[test]
    fn test_a_contact_request_given_a_group_s_id_is_refused_and_the_group_still_joined() {
        // Carol, invited to Alice's group with Bob, reads its id, and sends Bob
        // a request of her own under it before he joins. Joined, it would leave
        // Alice's group refused on his device as already joined, for good.
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_uuid = new_group_uuid();

        let creation = alice
            .client
            .create_group(
                Some(group_uuid.clone()),
                vec![bob.invitation(), carol.invitation()],
                None,
            )
            .unwrap();

        // The one way this library lets her aim at that id.
        let request = carol
            .client
            .create_group(Some(group_uuid.clone()), vec![bob.invitation()], None)
            .unwrap();

        assert_eq!(request.mls_group_id, creation.mls_group_id);

        let before = bob.store.records();

        // Opened as a request is, expecting its sender alone.
        let error = bob
            .client
            .join_group(request.welcome, None, uuids(&[&carol]), false)
            .expect_err("a request under a group's id must be refused");

        assert!(matches!(error, MlsError::UnexpectedGroupId));
        assert_eq!(bob.store.records(), before);

        let joined = bob
            .client
            .join_group(
                creation.welcome,
                Some(group_uuid),
                uuids(&[&alice, &carol]),
                false,
            )
            .unwrap();

        assert_eq!(joined.mls_group_id, creation.mls_group_id);
    }

    /// A round trip through DuckCount's client of pruning: the key packages
    /// it just generated are all kept.
    #[test]
    fn test_a_client_prunes_none_of_the_key_packages_it_just_generated() {
        let bob = TestUser::new();

        bob.client.generate_key_packages(3).unwrap();

        assert_eq!(bob.client.prune_key_packages().unwrap(), 0);
        assert_eq!(bob.store.count(MlsNamespace::KeyPackage), 4);
    }

    /// The id an inspection names is the one the join stores the group under,
    /// for a group the DuckCount API holds as for a channel.
    #[test]
    fn test_an_inspection_names_the_id_the_join_stores_the_group_under() {
        let alice = TestUser::new();
        let bob = TestUser::new();

        for group_uuid in [Some(new_group_uuid()), None] {
            let creation = alice
                .client
                .create_group(group_uuid.clone(), vec![bob.invitation()], None)
                .unwrap();

            let inspection = bob
                .client
                .inspect_welcome(creation.welcome.clone(), group_uuid.clone())
                .unwrap();

            assert_eq!(inspection.mls_group_id, creation.mls_group_id);

            let joined = bob
                .client
                .join_group(creation.welcome, group_uuid, uuids(&[&alice]), false)
                .unwrap();

            assert_eq!(joined.mls_group_id, inspection.mls_group_id);
        }
    }

    /// The key packages [`TestUser::invitation`] would hand out, the
    /// last-resort one and a one-time one, from one publication of `user`'s.
    fn last_resort_and_one_time(user: &TestUser) -> (InviteeKeyPackage, InviteeKeyPackage) {
        let bundle = user.client.generate_key_packages(1).unwrap();

        let invitee = |key_package: &Vec<u8>| InviteeKeyPackage {
            user_uuid: user.uuid.clone(),
            key_package: key_package.clone(),
        };

        (
            invitee(&bundle.last_resort_key_package),
            invitee(&bundle.one_time_key_packages[0]),
        )
    }

    /// A Welcome sealed to the last-resort key package says so, as inspected
    /// and as joined, and one sealed to a one-time key package does not; a
    /// last-resort key package a later publication retired still opens one,
    /// for the grace DuckCount gives it.
    #[test]
    fn test_a_welcome_says_whether_it_is_sealed_to_the_last_resort_key_package() {
        let alice = TestUser::new();
        let bob = TestUser::new();

        let (last_resort, one_time) = last_resort_and_one_time(&bob);

        // Retires the last-resort key package Alice holds.
        bob.client.generate_key_packages(0).unwrap();
        assert_eq!(bob.client.prune_key_packages().unwrap(), 0);

        for (invitee, from_last_resort) in [(last_resort, true), (one_time, false)] {
            let creation = alice
                .client
                .create_group(None, vec![invitee], None)
                .unwrap();

            let inspection = bob
                .client
                .inspect_welcome(creation.welcome.clone(), None)
                .unwrap();

            assert_eq!(inspection.from_last_resort, from_last_resort);

            let joined = bob
                .client
                .join_group(creation.welcome, None, uuids(&[&alice]), false)
                .unwrap();

            assert_eq!(joined.from_last_resort, from_last_resort);
        }
    }

    /// An [`MlsStore`] whose writes of pins fail while `failing_pins` is set.
    struct PinFailingStore {
        inner: Arc<TestStore>,
        failing_pins: AtomicBool,
    }

    impl MlsStore for PinFailingStore {
        fn get(
            &self,
            namespace: MlsNamespace,
            key: Vec<u8>,
        ) -> Result<Option<Vec<u8>>, MlsStoreError> {
            self.inner.get(namespace, key)
        }

        fn put(
            &self,
            namespace: MlsNamespace,
            key: Vec<u8>,
            value: Vec<u8>,
        ) -> Result<(), MlsStoreError> {
            if namespace == MlsNamespace::IdentityPin && self.failing_pins.load(Ordering::SeqCst) {
                return Err(MlsStoreError::Failed("pins".to_string()));
            }

            self.inner.put(namespace, key, value)
        }

        fn delete(&self, namespace: MlsNamespace, key: Vec<u8>) -> Result<(), MlsStoreError> {
            self.inner.delete(namespace, key)
        }

        fn keys(&self, namespace: MlsNamespace) -> Result<Vec<Vec<u8>>, MlsStoreError> {
            self.inner.keys(namespace)
        }
    }

    /// A join whose pins fail to be written once it stored the group is
    /// recovered as the host does: from the id the inspection before it
    /// named, pinning the members from there.
    #[test]
    fn test_a_join_failing_once_the_group_is_stored_is_recovered_from_its_inspection() {
        let alice = TestUser::new();
        let bob_uuid = Uuid::new_v4().to_string();

        let store = Arc::new(PinFailingStore {
            inner: TestStore::new(),
            failing_pins: AtomicBool::new(false),
        });
        let bob = MlsClient::new(bob_uuid.clone(), SECRET.to_vec(), store.clone()).unwrap();

        let group_uuid = new_group_uuid();
        let invitee = InviteeKeyPackage {
            user_uuid: bob_uuid,
            key_package: bob.generate_key_packages(1).unwrap().one_time_key_packages[0].clone(),
        };

        let creation = alice
            .client
            .create_group(Some(group_uuid.clone()), vec![invitee], None)
            .unwrap();

        let inspection = bob
            .inspect_welcome(creation.welcome.clone(), Some(group_uuid.clone()))
            .unwrap();

        store.failing_pins.store(true, Ordering::SeqCst);

        let join = || {
            bob.join_group(
                creation.welcome.clone(),
                Some(group_uuid.clone()),
                inspection.member_uuids.clone(),
                true,
            )
        };

        assert!(matches!(join(), Err(MlsError::StorageFailed(_))));

        store.failing_pins.store(false, Ordering::SeqCst);

        // The Welcome is spent: its one-time key package went with the join.
        assert!(matches!(join(), Err(MlsError::ProtocolFailed(_))));
        assert_eq!(bob.pinned_signature_key(alice.uuid.clone()).unwrap(), None);

        let group = bob.load_group(inspection.mls_group_id).unwrap();

        assert_eq!(
            group.pin_members(inspection.member_uuids).unwrap(),
            uuids(&[&alice])
        );
        assert_eq!(
            bob.pinned_signature_key(alice.uuid.clone()).unwrap(),
            Some(alice.client.signature_public_key())
        );
    }

    /// Each call that pins names those it pinned just now, and nobody pinned
    /// before.
    #[test]
    fn test_pinning_calls_name_who_they_pinned_just_now() {
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        let group_uuid = new_group_uuid();

        let creation = alice
            .client
            .create_group(
                Some(group_uuid.clone()),
                vec![bob.invitation(), carol.invitation()],
                None,
            )
            .unwrap();

        let mut invitees = uuids(&[&bob, &carol]);
        invitees.sort();
        let mut newly_pinned = creation.newly_pinned_user_uuids.clone();
        newly_pinned.sort();

        assert_eq!(newly_pinned, invitees);

        bob.client
            .pin_identity(alice.uuid.clone(), alice.client.signature_public_key())
            .unwrap();

        let joined = bob
            .client
            .join_group(
                creation.welcome,
                Some(group_uuid),
                uuids(&[&alice, &carol]),
                true,
            )
            .unwrap();

        assert_eq!(joined.newly_pinned_user_uuids, uuids(&[&carol]));

        let bob_group = bob.client.load_group(joined.mls_group_id).unwrap();

        assert!(
            bob_group
                .pin_members(uuids(&[&alice, &carol]))
                .unwrap()
                .is_empty()
        );

        let dave = TestUser::new();
        let alice_group = alice.client.load_group(creation.mls_group_id).unwrap();
        let addition = alice_group
            .add_members(vec![dave.invitation()], None)
            .unwrap();

        assert_eq!(addition.newly_pinned_user_uuids, uuids(&[&dave]));
    }

    /// `user`'s key, as pinned for them.
    fn pinned(user: &TestUser) -> PinnedIdentity {
        PinnedIdentity {
            user_uuid: user.uuid.clone(),
            signature_key: user.client.signature_public_key(),
        }
    }

    /// `identities`, sorted by UUID, as the store lists them.
    fn sorted(mut identities: Vec<PinnedIdentity>) -> Vec<PinnedIdentity> {
        identities.sort_by(|a, b| a.user_uuid.cmp(&b.user_uuid));
        identities
    }

    /// What the host copies of every pin it holds is what it puts back after
    /// a log-out, all of it at once.
    #[test]
    fn test_the_pins_listed_are_the_pins_put_back() {
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        for peer in [&bob, &carol] {
            alice
                .client
                .pin_identity(peer.uuid.clone(), peer.client.signature_public_key())
                .unwrap();
        }

        let copy = alice.client.pinned_identities().unwrap();

        assert_eq!(copy, sorted(vec![pinned(&bob), pinned(&carol)]));

        let signed_back_in = signed_back_in(&alice, &[]);

        assert!(
            signed_back_in
                .client
                .pinned_identities()
                .unwrap()
                .is_empty()
        );

        let mut restored = signed_back_in.client.pin_identities(copy.clone()).unwrap();
        restored.sort();

        let mut expected = uuids(&[&bob, &carol]);
        expected.sort();

        assert_eq!(restored, expected);
        assert_eq!(signed_back_in.client.pinned_identities().unwrap(), copy);
        assert!(
            signed_back_in
                .client
                .pin_identities(copy)
                .unwrap()
                .is_empty()
        );
    }

    /// A store a log-out emptied takes back the whole copy, and one opened
    /// with no copy yet hands every pin over for one.
    #[test]
    fn test_checking_the_pin_copy_puts_back_what_the_store_lost() {
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();

        for peer in [&bob, &carol] {
            alice
                .client
                .pin_identity(peer.uuid.clone(), peer.client.signature_public_key())
                .unwrap();
        }

        // The first open with no copy kept.
        let check = alice.client.check_pin_copy(Vec::new(), Vec::new()).unwrap();
        let copy = check.uncopied_pins.clone();

        assert_eq!(
            check,
            PinCopyCheck {
                restored_user_uuids: Vec::new(),
                mismatched_user_uuids: Vec::new(),
                cleared_again_user_uuids: Vec::new(),
                uncopied_pins: sorted(vec![pinned(&bob), pinned(&carol)]),
            }
        );

        let signed_back_in = signed_back_in(&alice, &[]);
        let check = signed_back_in
            .client
            .check_pin_copy(copy.clone(), Vec::new())
            .unwrap();

        assert_eq!(
            check.restored_user_uuids,
            copy.iter()
                .map(|identity| identity.user_uuid.clone())
                .collect::<Vec<_>>()
        );
        assert!(check.mismatched_user_uuids.is_empty());
        assert!(check.cleared_again_user_uuids.is_empty());
        assert!(check.uncopied_pins.is_empty());
        assert_eq!(signed_back_in.client.pinned_identities().unwrap(), copy);
    }

    /// A pin the store holds under another key than the copy is left, and
    /// named, without holding back the rest of the copy; one the host cleared,
    /// brought back by a store rolled back, is cleared again.
    #[test]
    fn test_checking_the_pin_copy_settles_each_key_it_disagrees_on() {
        let alice = TestUser::new();
        let bob = TestUser::new();
        let carol = TestUser::new();
        let dave = TestUser::new();
        let erin = TestUser::new();

        let old_key = b"a key cleared since".to_vec();
        let other_key = b"a key never seen".to_vec();

        // The store, as a rollback left it: Bob under a key the host cleared
        // for him, Carol under one it never knew, Dave under a key the host
        // cleared and holds no copy for, Erin lost.
        for (peer, key) in [(&bob, &old_key), (&carol, &other_key), (&dave, &old_key)] {
            alice
                .client
                .pin_identity(peer.uuid.clone(), key.clone())
                .unwrap();
        }

        let copy = vec![pinned(&bob), pinned(&carol), pinned(&erin)];
        let cleared = [&bob, &dave]
            .into_iter()
            .map(|peer| PinnedIdentity {
                user_uuid: peer.uuid.clone(),
                signature_key: old_key.clone(),
            })
            .collect();

        let check = alice.client.check_pin_copy(copy, cleared).unwrap();

        let mut cleared_again = uuids(&[&bob, &dave]);
        cleared_again.sort();

        assert_eq!(
            check,
            PinCopyCheck {
                restored_user_uuids: uuids(&[&erin]),
                mismatched_user_uuids: uuids(&[&carol]),
                cleared_again_user_uuids: cleared_again,
                uncopied_pins: Vec::new(),
            }
        );
        assert_eq!(
            alice.client.pinned_identities().unwrap(),
            sorted(vec![
                pinned(&bob),
                PinnedIdentity {
                    user_uuid: carol.uuid.clone(),
                    signature_key: other_key,
                },
                pinned(&erin),
            ])
        );
    }

    /// A copy or a list of cleared keys naming a UUID not in canonical form,
    /// or a copy holding two keys for one user, changes nothing; the same key
    /// twice counts once.
    #[test]
    fn test_checking_a_pin_copy_it_cannot_take_changes_nothing() {
        let alice = TestUser::new();
        let bob = TestUser::new();

        let uppercase = PinnedIdentity {
            user_uuid: bob.uuid.to_uppercase(),
            signature_key: bob.client.signature_public_key(),
        };
        let other_key = PinnedIdentity {
            user_uuid: bob.uuid.clone(),
            signature_key: b"another key".to_vec(),
        };

        let before = alice.store.records();

        for (copy, cleared) in [
            (vec![pinned(&bob), uppercase.clone()], Vec::new()),
            (vec![pinned(&bob)], vec![uppercase]),
            (vec![pinned(&bob), other_key], Vec::new()),
        ] {
            assert!(matches!(
                alice.client.check_pin_copy(copy, cleared),
                Err(MlsError::InvalidCredential)
            ));
            assert_eq!(alice.store.records(), before);
        }

        let check = alice
            .client
            .check_pin_copy(vec![pinned(&bob), pinned(&bob)], Vec::new())
            .unwrap();

        assert_eq!(check.restored_user_uuids, uuids(&[&bob]));
        assert_eq!(
            alice.client.pinned_identities().unwrap(),
            vec![pinned(&bob)]
        );
    }
}
