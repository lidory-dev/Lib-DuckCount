#[cfg(test)]
mod tests {
    use crate::cryptography::{
        encryption::keys::{
            DETERMINISTIC_ENCRYPTION_KEY_SIZE, KeyUsage, NON_DETERMINISTIC_ENCRYPTION_KEY_SIZE,
            derive_key, generate_symmetric_deterministic_encryption_key,
            generate_symmetric_encryption_key,
        },
        password::generate_password,
        tests::to_hex,
    };
    use argon2::password_hash::SaltString;
    use argon2::{Algorithm, Argon2, Params, Version};
    use rand::rngs::OsRng;

    #[test]
    fn test_generate_symmetric_deterministic_encryption_key() {
        let symmetric_deterministic_encryption_key =
            generate_symmetric_deterministic_encryption_key();

        let symmetric_deterministic_encryption_key_bis =
            generate_symmetric_deterministic_encryption_key();

        assert_eq!(
            symmetric_deterministic_encryption_key.len(),
            DETERMINISTIC_ENCRYPTION_KEY_SIZE
        );

        assert_ne!(
            symmetric_deterministic_encryption_key,
            symmetric_deterministic_encryption_key_bis
        );
    }

    #[test]
    fn test_generate_symmetric_encryption_key() {
        let symmetric_encryption_key = generate_symmetric_encryption_key();

        let symmetric_encryption_key_bis = generate_symmetric_encryption_key();

        assert_eq!(
            symmetric_encryption_key.len(),
            NON_DETERMINISTIC_ENCRYPTION_KEY_SIZE
        );

        assert_ne!(symmetric_encryption_key, symmetric_encryption_key_bis)
    }

    #[test]
    fn test_derive_key_deterministic() {
        let rng = OsRng;

        let password = generate_password();
        let salt = SaltString::generate(rng);

        let key1 = derive_key(
            &password.as_bytes().to_vec(),
            salt.to_string(),
            KeyUsage::Deterministic,
        )
        .unwrap();

        let key2 = derive_key(
            &password.as_bytes().to_vec(),
            salt.to_string(),
            KeyUsage::Deterministic,
        )
        .unwrap();

        assert_eq!(key1, key2);
        assert_eq!(key1.len(), DETERMINISTIC_ENCRYPTION_KEY_SIZE);
    }

    #[test]
    fn test_derive_key_non_deterministic() {
        let rng = OsRng;

        let password = generate_password();
        let salt = SaltString::generate(rng);

        let key1 = derive_key(
            &password.as_bytes().to_vec(),
            salt.to_string(),
            KeyUsage::NonDeterministic,
        )
        .unwrap();

        let key2 = derive_key(
            &password.as_bytes().to_vec(),
            salt.to_string(),
            KeyUsage::NonDeterministic,
        )
        .unwrap();

        assert_eq!(key1, key2);
        assert_eq!(key1.len(), NON_DETERMINISTIC_ENCRYPTION_KEY_SIZE);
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
