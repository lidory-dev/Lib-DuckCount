#[cfg(doc)]
use std::sync::Mutex;

use lidory_crypto_core::opaque::{AuthenticationError, reauth};

use crate::cryptography::authentication::DUCKCOUNT_OPAQUE;

/// Represents a client-side OPAQUE login session.
///
/// Holds the intermediate login state between the `start` and `finish`
/// steps of the OPAQUE password-authenticated key exchange protocol. The state
/// is guarded by a [`Mutex`] so the object can be shared safely across threads
/// via the UniFFI bindings.
#[derive(uniffi::Object)]
pub(crate) struct ReAuth(reauth::ReAuth);

#[uniffi::export]
impl ReAuth {
    /// Creates a new [`ReAuth`] with an empty internal state.
    ///
    /// The returned instance must have [`start`](Self::start) called on it
    /// before [`finish`](Self::finish) can succeed.
    ///
    /// # Returns
    ///
    /// A fresh `ReAuth` ready to begin the OPAQUE login flow.
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self(reauth::ReAuth::new(&DUCKCOUNT_OPAQUE))
    }

    /// Generates the credential request bytes using the provided password.
    ///
    /// # Arguments
    ///
    /// * `password` - A string slice that holds the password for re-authentication.
    ///
    /// # Returns
    ///
    /// A `Result` containing containing a vector of bytes representing the serialized message if successful,
    /// or an [AuthenticationError] otherwise.
    pub(crate) fn start(&self, password: &str) -> Result<Vec<u8>, AuthenticationError> {
        self.0.start(password)
    }

    /// Generates the final message bytes for completing the re-authentication process.
    ///
    /// # Arguments
    ///
    /// * `credential_response_bytes` - A reference to a byte vector representing the serialized credential response.
    /// * `password` - A string slice that holds the password for login.
    ///
    /// # Returns
    ///
    /// A `Result` containing a vector of bytes representing the serialized final message if successful,
    /// or an [AuthenticationError] otherwise.
    pub(crate) fn finish(
        &self,
        credential_response_bytes: &Vec<u8>,
        password: &str,
    ) -> Result<Vec<u8>, AuthenticationError> {
        self.0.finish(credential_response_bytes, password)
    }
}
