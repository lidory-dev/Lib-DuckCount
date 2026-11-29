#[cfg(doc)]
use std::sync::Mutex;

use lidory_crypto_core::{
    encryption::encrypted_field::EncryptedField,
    opaque::{
        AuthenticationError,
        login::{self, LoginFinishResult},
    },
};

use crate::cryptography::authentication::DUCKCOUNT_OPAQUE;

/// Represents a client-side OPAQUE login session.
///
/// Holds the intermediate login state between the `start` and `finish`
/// steps of the OPAQUE password-authenticated key exchange protocol. The state
/// is guarded by a [`Mutex`] so the object can be shared safely across threads
/// via the UniFFI bindings.
#[derive(uniffi::Object)]
pub(crate) struct Login(login::Login);

#[uniffi::export]
impl Login {
    /// Creates a new [`Login`] with an empty internal state.
    ///
    /// The returned instance must have [`start`](Self::start) called on it
    /// before [`finish`](Self::finish) can succeed.
    ///
    /// # Returns
    ///
    /// A fresh `Login` ready to begin the OPAQUE login flow.
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self(login::Login::new(&DUCKCOUNT_OPAQUE))
    }

    /// Generates the credential request bytes using the provided password.
    ///
    /// # Arguments
    ///
    /// * `password` - A string slice that holds the password for login.
    ///
    /// # Returns
    ///
    /// A `Result` containing containing a vector of bytes representing the serialized message if successful,
    /// or an [AuthenticationError] otherwise.
    pub(crate) fn start(&self, password: &str) -> Result<Vec<u8>, AuthenticationError> {
        self.0.start(password)
    }

    /// Completes the login process, producing the final message to send to the
    /// server and keeping the export key for
    /// [`unseal_root_key`](Self::unseal_root_key).
    ///
    /// # Arguments
    ///
    /// * `credential_response_bytes` - A reference to a byte vector representing the serialized credential response.
    /// * `password` - A string slice that holds the password for login.
    ///
    /// # Returns
    ///
    /// A `Result` containing a [`LoginFinishResult`] if successful, or an
    /// [`AuthenticationError`] otherwise. On success the result holds the
    /// serialized `CredentialFinalization` message to send to the server. The
    /// export key derived from the password is not returned: it stays in this
    /// object, never leaving the client, until
    /// [`unseal_root_key`](Self::unseal_root_key) opens the root key with it.
    ///
    /// # Errors
    ///
    /// Returns [`AuthenticationError::FinishCalledBeforeStart`] if
    /// [`start`](Self::start) has not been called, or a deserialization error if
    /// the stored state or the credential response is invalid. A failure of the
    /// finish step itself (which includes an incorrect password) yields
    /// [`AuthenticationError::ClientLoginFinalizationFailed`].
    pub(crate) fn finish(
        &self,
        credential_response_bytes: &Vec<u8>,
        password: &str,
    ) -> Result<LoginFinishResult, AuthenticationError> {
        self.0.finish(credential_response_bytes, password)
    }

    /// Decrypts the root key that was sealed with the export key derived from
    /// the user's password.
    ///
    /// Uses the export key stored by [`finish`](Self::finish) as the symmetric
    /// key. The export key is zeroized once the root key has been recovered, so
    /// this method succeeds at most once per login session.
    ///
    /// # Arguments
    ///
    /// * `encrypted_root_key` - A reference to the [`EncryptedField`] holding the ciphertext and nonce of the sealed root key.
    ///
    /// # Returns
    ///
    /// A `Result` containing a vector of bytes representing the plaintext root
    /// key if successful, or an [`AuthenticationError`] otherwise. The root key
    /// never leaves the client and is suitable for decrypting the vault's key ring.
    ///
    /// # Errors
    ///
    /// Returns [`AuthenticationError::MutexAcquisitionFailed`] if the export key
    /// mutex is poisoned, or [`AuthenticationError::RootKeyDecryptionFailed`] if
    /// decryption fails. The latter also covers the case where
    /// [`finish`](Self::finish) has not been called and no export key is
    /// available.
    pub(crate) fn unseal_root_key(
        &self,
        encrypted_root_key: &EncryptedField,
    ) -> Result<Vec<u8>, AuthenticationError> {
        self.0.unseal_root_key(encrypted_root_key)
    }
}
