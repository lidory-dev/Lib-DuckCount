use std::sync::Mutex;

use opaque_ke::{ClientLogin, CredentialResponse};
use rand::rngs::OsRng;
use zeroize::{Zeroize, Zeroizing};

use crate::cryptography::authentication::{
    AuthenticationError, DUCKCOUNT_OPAQUE, DefaultCipherSuite, OpaqueProfile,
    login_finish_parameters,
};

/// Represents a client-side OPAQUE login session.
///
/// Holds the intermediate login state between the `start` and `finish`
/// steps of the OPAQUE password-authenticated key exchange protocol. The state
/// is guarded by a [`Mutex`] so the object can be shared safely across threads
/// via the UniFFI bindings.
#[derive(uniffi::Object)]
pub(crate) struct ReAuth {
    /// Serialized `ClientLogin` state produced by `start` and consumed by
    /// `finish`. Empty until `start` has been called successfully.
    state: Mutex<Zeroizing<Vec<u8>>>,
    /// What `finish` finishes the login under.
    profile: &'static OpaqueProfile,
}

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
        Self::with_profile(&DUCKCOUNT_OPAQUE)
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
        let mut state = self
            .state
            .lock()
            .map_err(|_| AuthenticationError::MutexAcquisitionFailed)?;

        let mut rng = OsRng;

        let client_login = ClientLogin::<DefaultCipherSuite>::start(&mut rng, password.as_bytes())
            .map_err(|_| AuthenticationError::StartingLoginFailed)?;

        let mut serialized = client_login.state.serialize();
        *state = Zeroizing::new(serialized.to_vec());
        serialized.zeroize();

        Ok(client_login.message.serialize().to_vec())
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
        let mut state = self
            .state
            .lock()
            .map_err(|_| AuthenticationError::MutexAcquisitionFailed)?;

        if state.is_empty() {
            return Err(AuthenticationError::FinishCalledBeforeStart);
        }

        let client_login = ClientLogin::<DefaultCipherSuite>::deserialize(&state)
            .map_err(|_| AuthenticationError::ClientLoginStateDeserializationFailed)?;

        state.zeroize();

        let mut rng = OsRng;

        let client_login_finish = client_login
            .finish(
                &mut rng,
                password.as_bytes(),
                CredentialResponse::deserialize(credential_response_bytes)
                    .map_err(|_| AuthenticationError::CredentialResponseDeserializationFailed)?,
                login_finish_parameters(self.profile),
            )
            .map_err(|error| {
                AuthenticationError::ClientLoginFinalizationFailed(error.to_string())
            })?;

        Ok(client_login_finish.message.serialize().to_vec())
    }
}

impl ReAuth {
    /// Creates a new [`ReAuth`] with an empty internal state, finishing under
    /// `profile` where [`new`](Self::new) finishes under DuckCount's.
    pub fn with_profile(profile: &'static OpaqueProfile) -> Self {
        Self {
            state: Mutex::new(Zeroizing::new(Vec::new())),
            profile,
        }
    }
}
