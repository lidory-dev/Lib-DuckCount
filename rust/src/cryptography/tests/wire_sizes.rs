#[cfg(test)]
mod tests {
    //! The largest message of each kind the app sends, built through this
    //! library as the app builds it, against the cap the DuckCount API holds
    //! the field it travels in to.
    //!
    //! Nothing in a message's size is the user's: it grows with the members of
    //! a group, the keys a share carries and the beneficiaries of each, all of
    //! them capped, and with whatever mls-rs and the cipher suite make of
    //! those. A change to either can grow every message past what the API
    //! takes, which nothing else would show until a group of a hundred was
    //! refused, so the worst cases are built here, a hundred members at a time.

    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use base64::Engine;
    use base64::prelude::BASE64_STANDARD;
    use lidory_crypto_core::mls::config::mls_rules;
    use lidory_crypto_core::mls::storage::{MlsNamespace, MlsStore, MlsStoreError};
    use lidory_crypto_core::mls::tree_bounds::max_tree_message_len;
    use lidory_crypto_core::mls::types::InviteeKeyPackage;
    use lidory_crypto_core::signatures::suite::{CIPHER_SUITE, crypto_provider};
    use mls_rs::identity::SigningIdentity;
    use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
    use mls_rs::{CipherSuiteProvider, Client, CryptoProvider, ExtensionList};
    use serde_json::{Map, Value, json};
    use uuid::Uuid;

    use crate::cryptography::mls::client::MlsClient;
    use crate::cryptography::mls::{DUCKCOUNT_MLS, MAX_GROUP_MEMBERS};

    // The DuckCount API's caps, each the most characters the field may hold as
    // it sits in the request's JSON, Base64 or the envelope's own JSON. They
    // change with the API's (`MAX_WELCOME_LENGTH` and the others it defines
    // beside it), and this has to keep up.

    /// `welcome_message`, on `POST /groups` and `POST /groups/{uuid}/members`.
    const MAX_WELCOME_LENGTH: usize = 512 * 1024;

    /// `commit_message`, on `POST` and `DELETE /groups/{uuid}/members`, and on
    /// `POST /groups/{uuid}/commits/rejoin`.
    const MAX_COMMIT_LENGTH: usize = 640 * 1024;

    /// `group_info`, on `PUT /groups/{uuid}/group-info`: as long as a Welcome
    /// may be, which carries the same tree.
    const MAX_GROUP_INFO_LENGTH: usize = 512 * 1024;

    /// `profile_keys_message`, `key_message` and a group post's `ciphertext`.
    const MAX_GROUP_APPLICATION_MESSAGE_LENGTH: usize = 32 * 1024;

    /// A direct message's `ciphertext`, the envelope the app sends it in.
    const MAX_DIRECT_MESSAGE_LENGTH: usize = 256 * 1024;

    /// Each key package of `PUT /users/{uuid}/key-package`.
    const MAX_KEY_PACKAGE_LENGTH: usize = 8 * 1024;

    /// The most serialized plaintext one share of the keys to one-time
    /// expenses carries, `ExpenseKeyShare.MAX_PLAINTEXT_BYTES` in the app,
    /// which cuts a larger one into shares of at most this.
    const MAX_KEY_SHARE_PLAINTEXT: usize = 96 * 1024;

    const SECRET: &[u8] = b"&eHml-C_AFyWdylXLd50";

    /// An [`MlsStore`] kept in memory, standing in for the host's database.
    #[derive(Default)]
    struct MemoryStore {
        records: Mutex<HashMap<(u8, Vec<u8>), Vec<u8>>>,
    }

    impl MlsStore for MemoryStore {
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

    /// The key packages of `count` users nobody has met, each from a plain
    /// mls-rs client running the rules of this library: opening an
    /// [`MlsClient`] derives its sealing key slowly by design, which a hundred
    /// members cannot afford.
    fn stranger_invitations(count: usize) -> Vec<InviteeKeyPackage> {
        (0..count)
            .map(|_| {
                let user_uuid = Uuid::new_v4().to_string();

                let crypto_provider = crypto_provider();
                let cipher_suite_provider =
                    crypto_provider.cipher_suite_provider(CIPHER_SUITE).unwrap();
                let (secret, public) = cipher_suite_provider.signature_key_generate().unwrap();

                let key_package = Client::builder()
                    .identity_provider(BasicIdentityProvider)
                    .crypto_provider(crypto_provider)
                    .mls_rules(mls_rules())
                    .signing_identity(
                        SigningIdentity::new(
                            BasicCredential::new(user_uuid.clone().into_bytes()).into_credential(),
                            public,
                        ),
                        secret,
                        CIPHER_SUITE,
                    )
                    .build()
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

    /// A key as the app encodes one, Base64 of 32 bytes.
    fn encoded_key() -> String {
        BASE64_STANDARD.encode([7u8; 32])
    }

    /// The key to the profile of each of `member_uuids`, by UUID, as the app
    /// hands them out.
    fn profile_keys(member_uuids: &[String]) -> Map<String, Value> {
        member_uuids
            .iter()
            .map(|uuid| (uuid.clone(), Value::String(encoded_key())))
            .collect()
    }

    /// What the app's Welcome to a group of `member_uuids` hands over, its
    /// `WelcomePayload`: every member's profile key. The group's content key
    /// is no part of it, every member deriving it from the epoch the Welcome
    /// opens.
    fn welcome_payload(member_uuids: &[String]) -> Vec<u8> {
        json!({ "profile_keys": profile_keys(member_uuids) })
            .to_string()
            .into_bytes()
    }

    /// The application message the app's creator sends the members already in
    /// a group as he adds somebody, its `ProfileKeysMessage`: the largest the
    /// app posts in a group, a member's own profile key being a single key.
    fn profile_keys_message(member_uuids: &[String]) -> Vec<u8> {
        json!({ "type": "profile_keys", "profile_encryption_keys": profile_keys(member_uuids) })
            .to_string()
            .into_bytes()
    }

    /// `bytes` as the request carries them.
    fn wire_length(bytes: &[u8]) -> usize {
        BASE64_STANDARD.encode(bytes).len()
    }

    /// The most bytes a Base64 field of `length` characters decodes to.
    fn decoded_length(length: usize) -> usize {
        length / 4 * 3
    }

    /// Every group message the API takes is let through by the clients that
    /// receive it: a Commit, Proposal or application message up to the
    /// longest it takes, which is the length DuckCount's clients refuse past,
    /// and a Welcome or GroupInfo up to the longest it takes, within what a
    /// tree of [`MAX_GROUP_MEMBERS`] may hold.
    #[test]
    fn test_the_clients_take_every_group_message_the_api_takes() {
        assert_eq!(
            DUCKCOUNT_MLS.max_message_len,
            decoded_length(MAX_COMMIT_LENGTH)
        );

        for length in [
            MAX_GROUP_APPLICATION_MESSAGE_LENGTH,
            MAX_DIRECT_MESSAGE_LENGTH,
        ] {
            assert!(decoded_length(length) <= DUCKCOUNT_MLS.max_message_len);
        }

        for length in [MAX_WELCOME_LENGTH, MAX_GROUP_INFO_LENGTH] {
            assert!(decoded_length(length) <= max_tree_message_len(MAX_GROUP_MEMBERS));
        }
    }

    #[test]
    fn test_the_largest_message_of_each_kind_fits_the_cap_the_api_holds_it_to() {
        let creator_uuid = Uuid::new_v4().to_string();
        let creator = MlsClient::new(
            creator_uuid.clone(),
            SECRET.to_vec(),
            Arc::new(MemoryStore::default()),
        )
        .unwrap();

        // A group created with a hundred members, the most its Welcome
        // ever seats, handing over every member's profile key.
        let invitees = stranger_invitations(MAX_GROUP_MEMBERS - 1);
        let members = std::iter::once(creator_uuid.clone())
            .chain(invitees.iter().map(|invitee| invitee.user_uuid.clone()))
            .collect::<Vec<_>>();

        let group_uuid = Uuid::new_v4().to_string();

        let creation = creator
            .create_group(
                Some(group_uuid.clone()),
                invitees,
                Some(welcome_payload(&members)),
            )
            .unwrap();

        let creation_welcome = wire_length(&creation.welcome);
        assert!(
            creation_welcome <= MAX_WELCOME_LENGTH,
            "creation Welcome: {creation_welcome}"
        );

        let full = creator.load_group(creation.mls_group_id).unwrap();

        // The largest application message, to every other member of it.
        let posted = wire_length(
            &full
                .encrypt_application_message(profile_keys_message(&members))
                .unwrap(),
        );
        assert!(
            posted <= MAX_GROUP_APPLICATION_MESSAGE_LENGTH,
            "profile keys message: {posted}"
        );

        // The GroupInfo a member of a hundred exports for another to
        // rejoin from, the whole tree in it, and the Commit the other
        // rejoins with, which encrypts the path to every member: the
        // creator's own, back on a device a log-out emptied.
        let group_info = full.rejoin_group_info().unwrap();

        let exported = wire_length(&group_info);
        assert!(
            exported <= MAX_GROUP_INFO_LENGTH,
            "GroupInfo of a hundred: {exported}"
        );

        let signed_back_in = MlsClient::restore(
            creator_uuid.clone(),
            SECRET.to_vec(),
            Arc::new(MemoryStore::default()),
            creator.signature_private_key(),
            creator.signature_public_key(),
        )
        .unwrap();

        let rejoin = signed_back_in
            .rejoin_group(
                group_info,
                group_uuid,
                full.epoch().unwrap(),
                0,
                members[1..].to_vec(),
                Vec::new(),
                Vec::new(),
            )
            .unwrap();

        let rejoin_commit = wire_length(&rejoin.commit);
        assert!(
            rejoin_commit <= MAX_COMMIT_LENGTH,
            "rejoin of one of a hundred: {rejoin_commit}"
        );

        // Removing one of a hundred, which encrypts the path to every
        // member staying.
        let removal = wire_length(&full.remove_members(vec![members[1].clone()]).unwrap());
        assert!(
            removal <= MAX_COMMIT_LENGTH,
            "removal of one of a hundred: {removal}"
        );

        // Adding ninety-nine to a group of the creator alone, the largest
        // Commit there is: it carries every key package it adds.
        let alone = creator
            .create_group(
                Some(Uuid::new_v4().to_string()),
                stranger_invitations(1),
                None,
            )
            .unwrap();
        let alone = creator.load_group(alone.mls_group_id).unwrap();
        let only_other = alone
            .members()
            .unwrap()
            .into_iter()
            .map(|member| member.user_uuid)
            .find(|uuid| *uuid != creator_uuid)
            .unwrap();

        alone.remove_members(vec![only_other]).unwrap();
        alone.apply_pending_commit().unwrap();

        let addition = alone
            .add_members(
                stranger_invitations(MAX_GROUP_MEMBERS - 1),
                Some(welcome_payload(&members)),
            )
            .unwrap();

        let addition_commit = wire_length(&addition.commit);
        let addition_welcome = wire_length(&addition.welcome);
        assert!(
            addition_commit <= MAX_COMMIT_LENGTH,
            "addition Commit: {addition_commit}"
        );
        assert!(
            addition_welcome <= MAX_WELCOME_LENGTH,
            "addition Welcome: {addition_welcome}"
        );

        // A key package of each kind.
        let bundle = creator.generate_key_packages(1).unwrap();

        for key_package in
            std::iter::once(&bundle.last_resort_key_package).chain(&bundle.one_time_key_packages)
        {
            let length = wire_length(key_package);
            assert!(length <= MAX_KEY_PACKAGE_LENGTH, "key package: {length}");
        }

        // The largest share of expense keys, sent with the Welcome to the
        // channel while its peer has not been seen in it, in the envelope
        // the app sends a direct message in, its `DirectMessageEnvelope`.
        let channel = creator
            .create_group(None, stranger_invitations(1), None)
            .unwrap();
        let share = creator
            .load_group(channel.mls_group_id.clone())
            .unwrap()
            .encrypt_application_message(vec![b'k'; MAX_KEY_SHARE_PLAINTEXT])
            .unwrap();

        let envelope = json!({
            "mls_group_id": BASE64_STANDARD.encode(&channel.mls_group_id),
            "message": BASE64_STANDARD.encode(&share),
            "welcome": BASE64_STANDARD.encode(&channel.welcome),
        })
        .to_string()
        .len();
        assert!(
            envelope <= MAX_DIRECT_MESSAGE_LENGTH,
            "key share envelope: {envelope}"
        );
    }
}
