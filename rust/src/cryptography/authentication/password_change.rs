#[cfg(doc)]
use std::sync::Mutex;

use lidory_crypto_core::opaque::{
    AuthenticationError,
    password_change::{self, PasswordChangeFinishResult, PasswordChangeStartResult},
};

use crate::cryptography::authentication::DUCKCOUNT_OPAQUE;

/// Represents a client-side OPAQUE password change session.
///
/// A password change is two OPAQUE handshakes run side by side, started by
/// `POST /users/{user_uuid}/password` and finished by `PUT` on the same route: a
/// login with the current password, which proves to the server that the user
/// still knows it, and a registration of the new password under the same
/// credential identifier, from which the server builds the new password file.
/// Holds the intermediate state of both between the `start` and `finish` steps.
/// The states are guarded by [`Mutex`]es so the object can be shared safely
/// across threads via the UniFFI bindings.
///
/// The user stays who they are. Where
/// [Registration](super::registration::Registration) generates a root key,
/// [`finish`](Self::finish) is handed the one the user already has and seals
/// that same key under the new password. The root key seals the key ring, which
/// seals everything else, so its seal is the only thing a password reaches:
/// besides the password file, it is the only thing a change replaces.
#[derive(uniffi::Object)]
pub(crate) struct PasswordChange(password_change::PasswordChange);

#[uniffi::export]
impl PasswordChange {
    /// Creates a new [`PasswordChange`] with an empty internal state.
    ///
    /// The returned instance must have [`start`](Self::start) called on it
    /// before [`finish`](Self::finish) can succeed.
    ///
    /// # Returns
    ///
    /// A fresh `PasswordChange` ready to begin both OPAQUE flows.
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self(password_change::PasswordChange::new(&DUCKCOUNT_OPAQUE))
    }

    /// Generates the request bytes of both handshakes: a credential request for
    /// the current password and a registration request for the new one.
    ///
    /// Both states are kept only once both handshakes have started, so a
    /// failure leaves this object as it was.
    ///
    /// # Arguments
    ///
    /// * `current_password` - A string slice that holds the user's current password.
    /// * `new_password` - A string slice that holds the password replacing it.
    ///
    /// # Returns
    ///
    /// A `Result` containing a [`PasswordChangeStartResult`] if successful, or
    /// an [AuthenticationError] otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`AuthenticationError::StartingLoginFailed`] or
    /// [`AuthenticationError::StartingRegistrationFailed`] if either handshake
    /// cannot be started.
    pub(crate) fn start(
        &self,
        current_password: &str,
        new_password: &str,
    ) -> Result<PasswordChangeStartResult, AuthenticationError> {
        self.0.start(current_password, new_password)
    }

    /// Completes both handshakes, producing the two messages to send to the
    /// server and `root_key` sealed under the new password.
    ///
    /// The login is finished first, and it is what checks the current password:
    /// OPAQUE opens the envelope of the current password file with it, on this
    /// device. A wrong one therefore fails here, before the registration upload,
    /// the message that would replace the password file, is even built, and
    /// nothing is left to send. What protects the account is the server's own
    /// check of the credential finalization, which nobody can produce without
    /// the current password; this one is what lets the caller tell a wrong
    /// password from any other failure before anything is sent.
    ///
    /// Both states are consumed as soon as they are read back, whatever comes
    /// after, so a session finishes at most once, and a retry starts over from
    /// [`start`](Self::start), with a new `POST /users/{user_uuid}/password`:
    /// the server's state for an attempt is single-use as well.
    ///
    /// # Arguments
    ///
    /// * `credential_response_bytes` - The serialized credential response, the server's half of the login.
    /// * `registration_response_bytes` - The serialized registration response, the server's half of the registration.
    /// * `current_password` - A string slice that holds the password given to [`start`](Self::start) as the current one.
    /// * `new_password` - A string slice that holds the password given to [`start`](Self::start) as the new one.
    /// * `root_key` - The vault root key the user already has, as registration generated it and every login since unsealed it.
    ///   Taken by value so that this crate's copy of it is wiped once sealed.
    ///
    /// # Returns
    ///
    /// A `Result` containing a [`PasswordChangeFinishResult`] if successful, or
    /// an [`AuthenticationError`] otherwise. On success the result holds the
    /// serialized `CredentialFinalization` and `RegistrationUpload` messages and
    /// `root_key` sealed under the first
    /// [NON_DETERMINISTIC_ENCRYPTION_KEY_SIZE](lidory_crypto_core::encryption::keys::NON_DETERMINISTIC_ENCRYPTION_KEY_SIZE)
    /// bytes of the new password's export key, which a later
    /// [Login::unseal_root_key](super::login::Login::unseal_root_key) with the
    /// new password opens.
    ///
    /// # Errors
    ///
    /// Returns [`AuthenticationError::FinishCalledBeforeStart`] if
    /// [`start`](Self::start) has not been called, or a deserialization error if
    /// the stored states or either response is invalid. A failure of the login's
    /// finish step, which includes a wrong current password, yields
    /// [`AuthenticationError::ClientLoginFinalizationFailed`], as it does for a
    /// [Login](super::login::Login).
    pub(crate) fn finish(
        &self,
        credential_response_bytes: Vec<u8>,
        registration_response_bytes: Vec<u8>,
        current_password: &str,
        new_password: &str,
        root_key: Vec<u8>,
    ) -> Result<PasswordChangeFinishResult, AuthenticationError> {
        self.0.finish(
            credential_response_bytes,
            registration_response_bytes,
            current_password,
            new_password,
            root_key,
        )
    }
}
