#[cfg(test)]
mod tests {
    //! DuckCount's logins, through its own objects, against a server holding
    //! the context DuckCount-API holds; and the known answers of
    //! lidory-crypto-core's OPAQUE that DuckCount's password files and sealed
    //! root keys depend on. The core pins those too; these copies run through
    //! its public API, so that a core release changing either fails here
    //! before any account stops logging in.

    use argon2::{Algorithm, Argon2, Params, RECOMMENDED_SALT_LEN, Version};
    use lidory_crypto_core::{
        encryption::encrypted_field::EncryptedField,
        opaque::{
            AuthenticationError, DefaultCipherSuite, OpaqueProfile,
            password_change::{PasswordChangeFinishResult, PasswordChangeStartResult},
            registration::{Registration, RegistrationFinishResult},
            root_key_wrapping_key,
        },
    };
    use opaque_ke::{
        CipherSuite, CredentialFinalization, CredentialRequest, RegistrationRequest,
        RegistrationUpload, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
        generic_array::{GenericArray, typenum::U64},
        ksf::Ksf,
    };
    use rand::rngs::OsRng;

    use crate::cryptography::authentication::{
        DUCKCOUNT_OPAQUE, LOGIN_CONTEXT, login::Login, password_change::PasswordChange,
        reauth::ReAuth,
    };

    const USERNAME: &str = "duckcountgreatestuser";
    const PASSWORD: &str = "GJJ%As6Vkdz3m$Ujj$#v";
    const OTHER_PASSWORD: &str = "Cu2ScxGK0tvMA^6MBz3@";

    /// The login context as DuckCount-API holds it. Spelled out here rather than
    /// read from the lib, so that changing the lib's alone fails every login
    /// below.
    const SERVER_CONTEXT: &[u8] = b"duckcount:opaque:v1";

    /// What the server logs in under, as `opaque_login_parameters` in
    /// DuckCount-API.
    fn server_parameters() -> ServerLoginParameters<'static, 'static> {
        ServerLoginParameters {
            context: Some(SERVER_CONTEXT),
            ..Default::default()
        }
    }

    /// Runs a whole OPAQUE registration against an in-process server, returning
    /// what each side ends up holding: the client's finish result (which carries
    /// the vault root key, in the clear and sealed) and the server's password
    /// file.
    ///
    /// The server half is the same three-step exchange as `finish_registration`
    /// in DuckCount-API, kept here so the client can be tested without one.
    fn register(
        server_setup: &ServerSetup<DefaultCipherSuite>,
        password: &str,
    ) -> (RegistrationFinishResult, Vec<u8>) {
        let registration = Registration::new();

        let request_bytes = registration.start(password).unwrap();

        let server_start = ServerRegistration::<DefaultCipherSuite>::start(
            server_setup,
            RegistrationRequest::deserialize(&request_bytes).unwrap(),
            USERNAME.as_bytes(),
        )
        .unwrap();

        let finish_result = registration
            .finish(&server_start.message.serialize().to_vec(), password)
            .unwrap();

        let password_file = ServerRegistration::finish(
            RegistrationUpload::<DefaultCipherSuite>::deserialize(&finish_result.message).unwrap(),
        );

        (finish_result, password_file.serialize().to_vec())
    }

    /// Runs a whole OPAQUE login against an in-process server, returning the
    /// [Login] that finished it.
    ///
    /// The returned object still holds the export key, so it is the only thing
    /// that can unseal a root key, and only once.
    fn log_in(
        server_setup: &ServerSetup<DefaultCipherSuite>,
        password: &str,
        password_file_bytes: &[u8],
    ) -> Login {
        try_log_in(server_setup, password, password_file_bytes).unwrap()
    }

    /// [log_in], for a login that may be turned down: the client's finish step
    /// is where a password that does not open the password file's envelope
    /// fails.
    fn try_log_in(
        server_setup: &ServerSetup<DefaultCipherSuite>,
        password: &str,
        password_file_bytes: &[u8],
    ) -> Result<Login, AuthenticationError> {
        try_log_in_under(server_setup, password, password_file_bytes, SERVER_CONTEXT)
    }

    /// [try_log_in], against a server holding `context`.
    fn try_log_in_under(
        server_setup: &ServerSetup<DefaultCipherSuite>,
        password: &str,
        password_file_bytes: &[u8],
        context: &[u8],
    ) -> Result<Login, AuthenticationError> {
        let login = Login::new();

        let credential_request_bytes = login.start(password).unwrap();

        let password_file =
            ServerRegistration::<DefaultCipherSuite>::deserialize(password_file_bytes).unwrap();

        let server_start = ServerLogin::start(
            &mut OsRng,
            server_setup,
            Some(password_file),
            CredentialRequest::deserialize(&credential_request_bytes).unwrap(),
            USERNAME.as_bytes(),
            ServerLoginParameters {
                context: Some(context),
                ..Default::default()
            },
        )
        .unwrap();

        login.finish(&server_start.message.serialize().to_vec(), password)?;

        Ok(login)
    }

    /// The server's half of starting a password change, as
    /// `start_password_change` in DuckCount-API: a login against the stored
    /// password file and a registration of the new password, under the same
    /// identifier.
    ///
    /// Returns the login state the server finishes with, then the credential
    /// response and the registration response to hand to
    /// [PasswordChange::finish].
    fn answer_password_change(
        server_setup: &ServerSetup<DefaultCipherSuite>,
        password_file_bytes: &[u8],
        start_result: &PasswordChangeStartResult,
    ) -> (ServerLogin<DefaultCipherSuite>, Vec<u8>, Vec<u8>) {
        let password_file =
            ServerRegistration::<DefaultCipherSuite>::deserialize(password_file_bytes).unwrap();

        let server_login_start = ServerLogin::start(
            &mut OsRng,
            server_setup,
            Some(password_file),
            CredentialRequest::deserialize(&start_result.credential_request).unwrap(),
            USERNAME.as_bytes(),
            server_parameters(),
        )
        .unwrap();

        let server_registration_start = ServerRegistration::<DefaultCipherSuite>::start(
            server_setup,
            RegistrationRequest::deserialize(&start_result.registration_request).unwrap(),
            USERNAME.as_bytes(),
        )
        .unwrap();

        (
            server_login_start.state,
            server_login_start.message.serialize().to_vec(),
            server_registration_start.message.serialize().to_vec(),
        )
    }

    /// Runs a whole password change against an in-process server, returning
    /// what each side ends up holding: the client's finish result (which carries
    /// the root key sealed under the new password) and the server's new
    /// password file.
    ///
    /// The server half is [answer_password_change] and then what
    /// `finish_password_change` in DuckCount-API does: the login is finished,
    /// which is where the server checks the current password, before the new
    /// password file is built from the upload.
    fn change_password(
        server_setup: &ServerSetup<DefaultCipherSuite>,
        password_file_bytes: &[u8],
        current_password: &str,
        new_password: &str,
        root_key: &[u8],
    ) -> (PasswordChangeFinishResult, Vec<u8>) {
        let password_change = PasswordChange::new();

        let start_result = password_change
            .start(current_password, new_password)
            .unwrap();

        let (server_login, credential_response, registration_response) =
            answer_password_change(server_setup, password_file_bytes, &start_result);

        let finish_result = password_change
            .finish(
                credential_response,
                registration_response,
                current_password,
                new_password,
                root_key.to_vec(),
            )
            .unwrap();

        server_login
            .finish(
                CredentialFinalization::deserialize(&finish_result.credential_finalization)
                    .unwrap(),
                server_parameters(),
            )
            .unwrap();

        let password_file = ServerRegistration::finish(
            RegistrationUpload::<DefaultCipherSuite>::deserialize(
                &finish_result.registration_upload,
            )
            .unwrap(),
        );

        (finish_result, password_file.serialize().to_vec())
    }

    /// The round trip the whole scheme rests on: what registration sealed under
    /// the export key, a later login with the same password unseals byte for
    /// byte.
    ///
    /// The cost is spelled out in numbers here and asked of the suite, not of
    /// the stretching type, so lowering it or the suite going back to a plain
    /// `Argon2` fails here. The round trips below would pass at any cost.
    #[test]
    fn test_the_suite_stretches_passwords_with_argon2id_at_64_mib_and_3_passes() {
        let input = GenericArray::<u8, U64>::default();

        let stretched = <DefaultCipherSuite as CipherSuite>::Ksf::default()
            .hash(input.clone())
            .unwrap();

        let mut expected = [0u8; 64];
        Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(64 * 1024, 3, 1, None).unwrap(),
        )
        .hash_password_into(&input, &[0; RECOMMENDED_SALT_LEN], &mut expected)
        .unwrap();

        assert_eq!(stretched.as_slice(), expected);
    }

    /// This is what catches the export key being the wrong width for the AEAD
    /// helpers: [DefaultCipherSuite] hashes with SHA-512, so the export key is
    /// 64 bytes while AES-256-GCM takes 32, and without
    /// [root_key_wrapping_key](lidory_crypto_core::opaque::root_key_wrapping_key)
    /// registration fails outright.
    #[test]
    fn test_root_key_survives_a_registration_and_login_round_trip() {
        let server_setup = ServerSetup::<DefaultCipherSuite>::new(&mut OsRng);

        let (registration_result, password_file) = register(&server_setup, PASSWORD);

        let login = log_in(&server_setup, PASSWORD, &password_file);

        let sealed_root_key = EncryptedField::from_parts(
            &registration_result.encrypted_root_key.ciphertext,
            &registration_result.encrypted_root_key.nonce,
        );

        let root_key = login.unseal_root_key(&sealed_root_key).unwrap();

        assert_eq!(root_key, registration_result.root_key);
    }

    /// Pins the key the root key is sealed under: the export key's first 32
    /// bytes, as they are, and none from an export key shorter than that.
    #[test]
    fn test_the_root_key_is_sealed_under_the_first_32_bytes_of_the_export_key() {
        let export_key = (0u8..64).collect::<Vec<_>>();

        assert_eq!(
            root_key_wrapping_key(&export_key).unwrap().as_slice(),
            (0u8..32).collect::<Vec<_>>()
        );

        assert!(root_key_wrapping_key(&export_key[..31]).is_none());
    }

    /// A server on another configuration holds another context, or none, and
    /// the login does not complete: the right password opens the envelope, but
    /// the server's proof does not verify. The round trips above show the login
    /// does complete under the context the server does hold.
    #[test]
    fn test_a_login_fails_against_a_server_under_another_context() {
        let server_setup = ServerSetup::<DefaultCipherSuite>::new(&mut OsRng);

        let (_, password_file) = register(&server_setup, PASSWORD);

        for context in [b"".as_slice(), b"duckcount:opaque:v2".as_slice()] {
            assert!(matches!(
                try_log_in_under(&server_setup, PASSWORD, &password_file, context),
                Err(AuthenticationError::ClientLoginFinalizationFailed(_))
            ));
        }
    }

    /// A re-authentication runs under the server's context as a login does, and
    /// both ends accept each other's proof.
    #[test]
    fn test_a_reauth_completes_under_the_servers_context() {
        let server_setup = ServerSetup::<DefaultCipherSuite>::new(&mut OsRng);

        let (_, password_file) = register(&server_setup, PASSWORD);

        let reauth = ReAuth::new();

        let credential_request_bytes = reauth.start(PASSWORD).unwrap();

        let server_start = ServerLogin::start(
            &mut OsRng,
            &server_setup,
            Some(ServerRegistration::<DefaultCipherSuite>::deserialize(&password_file).unwrap()),
            CredentialRequest::deserialize(&credential_request_bytes).unwrap(),
            USERNAME.as_bytes(),
            server_parameters(),
        )
        .unwrap();

        let finalization = reauth
            .finish(&server_start.message.serialize().to_vec(), PASSWORD)
            .unwrap();

        server_start
            .state
            .finish(
                CredentialFinalization::deserialize(&finalization).unwrap(),
                server_parameters(),
            )
            .unwrap();
    }

    /// What the uniffi constructors bind every login to: the context
    /// DuckCount-API holds, spelled out.
    #[test]
    fn test_duckcount_logs_in_under_its_own_context() {
        assert_eq!(
            DUCKCOUNT_OPAQUE,
            OpaqueProfile {
                login_context: SERVER_CONTEXT,
            }
        );

        assert_eq!(LOGIN_CONTEXT, b"duckcount:opaque:v1");
    }

    /// The point of a password change: the user keeps the root key they have,
    /// so the key ring it seals, and everything under that, opens as before.
    /// A login with the new password against the new password file unseals the
    /// very key registration produced.
    #[test]
    fn test_a_password_change_keeps_the_root_key() {
        let server_setup = ServerSetup::<DefaultCipherSuite>::new(&mut OsRng);

        let (registration_result, password_file) = register(&server_setup, PASSWORD);

        let (change_result, new_password_file) = change_password(
            &server_setup,
            &password_file,
            PASSWORD,
            OTHER_PASSWORD,
            &registration_result.root_key,
        );

        let login = log_in(&server_setup, OTHER_PASSWORD, &new_password_file);

        let sealed_root_key = EncryptedField::from_parts(
            &change_result.encrypted_root_key.ciphertext,
            &change_result.encrypted_root_key.nonce,
        );

        let root_key = login.unseal_root_key(&sealed_root_key).unwrap();

        assert_eq!(root_key, registration_result.root_key);
    }
}
