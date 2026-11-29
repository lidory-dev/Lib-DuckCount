#[cfg(test)]
mod tests {
    //! Known answers of lidory-crypto-core's encryption that DuckCount's
    //! stored data depends on: the root key seal, deterministic encryption,
    //! the key the MLS records are sealed under and the JSON of an encrypted
    //! field. The core pins them too; these copies run through its public API,
    //! so that a core release changing any of them fails here before any data
    //! written so far stops opening.

    use argon2::{Algorithm, Argon2, Params, Version};
    use lidory_crypto_core::encryption::{
        decrypt::{
            decrypt_deterministically_using_symmetric_key, decrypt_using_symmetric_key,
            decrypt_using_symmetric_key_with_associated_data,
        },
        encrypt::encrypt_deterministically_using_symmetric_key,
        encrypted_field::EncryptedField,
        keys::{KeyUsage, derive_key},
    };

    use crate::cryptography::tests::{from_hex, to_hex};

    /// Pins deterministic encryption: AES-256-SIV under the fixed nonce, with
    /// no associated data. Changing either leaves what was sealed so far
    /// neither matched nor opened.
    #[test]
    fn test_deterministic_encryption_opens_and_seals_a_known_ciphertext() {
        let key = vec![0u8; 64];
        let sealed = from_hex("3477c7c5c0496ddfdbf897ccc17401ac1d");

        assert_eq!(
            encrypt_deterministically_using_symmetric_key(&key, &b"x".to_vec()).unwrap(),
            sealed
        );

        assert_eq!(
            decrypt_deterministically_using_symmetric_key(&key, &sealed).unwrap(),
            b"x"
        );
    }

    /// Test case 14 of the GCM specification: AES-256 under an all-zero key and nonce, with
    /// no associated data. Pinned against the bytes rather than a round trip, so that how
    /// the functions are arranged can change without ciphertexts sealed before associated
    /// data existed, the vault's among them, ceasing to open.
    #[test]
    fn test_decryption_without_associated_data_opens_a_known_ciphertext() {
        let key = vec![0u8; 32];
        let nonce = vec![0u8; 12];

        let sealed = from_hex(concat!(
            "cea7403d4d606b6e074ec5d3baf39d18",
            "d0d1c8a799996bf0265b98b5d48ab919",
        ));

        assert_eq!(
            decrypt_using_symmetric_key(&key, &sealed, &nonce).unwrap(),
            vec![0u8; 16],
        );

        assert_eq!(
            decrypt_using_symmetric_key_with_associated_data(&key, &sealed, &nonce, &Vec::new())
                .unwrap(),
            vec![0u8; 16],
        );

        assert!(
            decrypt_using_symmetric_key_with_associated_data(&key, &sealed, &nonce, &b"x".to_vec())
                .is_err()
        );
    }

    /// Pins the JSON an encrypted field is written as: each part in padded
    /// Base64, under its own name.
    #[test]
    fn test_an_encrypted_field_is_written_as_known_json() {
        let json = r#"{"ciphertext":"AQID","nonce":"BA=="}"#;

        let field = EncryptedField::from_parts(&vec![1, 2, 3], &vec![4]);

        assert_eq!(serde_json::to_string(&field).unwrap(), json);

        let read: EncryptedField = serde_json::from_str(json).unwrap();

        assert_eq!((read.ciphertext, read.nonce), (vec![1, 2, 3], vec![4]));
    }

    /// Pins the derivation the MLS sealing key comes from: Argon2id, version
    /// 0x13, 19 MiB, 2 passes and 1 lane, over the salt's text rather than
    /// what it decodes to, as many bytes as the key's use takes. A dependency
    /// moving its defaults would leave every record sealed so far unreadable.
    #[test]
    fn test_derive_key_known_answers() {
        let secret = b"&eHml-C_AFyWdylXLd50".to_vec();
        let salt = "AAAAAAAAAAAAAAAAAAAAAA";

        let known_answers = [
            (
                KeyUsage::NonDeterministic,
                "503eff639c9be69ec75b3fe83b78f938fce74fe1122ea8b328db5e94525325a9",
            ),
            (
                KeyUsage::Deterministic,
                concat!(
                    "7185b0fbc9645d5592bee22dce228d5c0fd96d82d830c4be0bc7b5f57e291ad1",
                    "15b1db61842558f1c97928ca0d261f93113f5fe0c132995db385de1989888cd5",
                ),
            ),
        ];

        for (key_usage, expected) in known_answers {
            let key = derive_key(&secret, salt.to_string(), key_usage).unwrap();

            let mut explicit = vec![0u8; key.len()];
            Argon2::new(
                Algorithm::Argon2id,
                Version::V0x13,
                Params::new(19 * 1024, 2, 1, None).unwrap(),
            )
            .hash_password_into(&secret, salt.as_bytes(), &mut explicit)
            .unwrap();

            assert_eq!(to_hex(&key), expected);
            assert_eq!(key, explicit);
        }
    }
}
