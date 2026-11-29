//! The one cipher suite this library speaks, and its primitives.

use mls_rs_core::crypto::{
    CipherSuite, CipherSuiteProvider, CryptoProvider, SignaturePublicKey, SignatureSecretKey,
};
use mls_rs_crypto_awslc::AwsLcCryptoProvider;

use crate::cryptography::signatures::error::MlsError;

/// The only cipher suite this library speaks: the X-Wing hybrid combining
/// ML-KEM-768 with X25519 (`CipherSuite(65100)`).
///
/// The identifier sits in the private-use range because hybrid post-quantum MLS
/// cipher suites are not yet IANA-registered. That is safe here because both
/// ends of every DuckCount session are this library, but it means the suite is
/// worth recording alongside each group so a future migration is a data change
/// rather than a code change.
pub const CIPHER_SUITE: CipherSuite = CipherSuite::ML_KEM_768_X25519;

/// The crypto provider, restricted to the single supported cipher suite.
///
/// Restriction is the point. `AwsLcCryptoProvider::new()` would also enable the
/// classical suites, and a client that supports them can be steered onto one by
/// a peer, losing post-quantum confidentiality without anything visibly going
/// wrong. With only [`CIPHER_SUITE`] enabled, a downgrade attempt fails instead.
pub fn crypto_provider() -> AwsLcCryptoProvider {
    AwsLcCryptoProvider::with_enabled_cipher_suites(vec![CIPHER_SUITE])
}

/// The primitives of [`CIPHER_SUITE`]: its signatures, hashes and AEAD.
///
/// # Errors
///
/// * `MlsError::ProtocolFailed` - If the cipher suite is unavailable.
pub fn cipher_suite_provider()
-> Result<<AwsLcCryptoProvider as CryptoProvider>::CipherSuiteProvider, MlsError> {
    crypto_provider()
        .cipher_suite_provider(CIPHER_SUITE)
        .ok_or_else(|| {
            MlsError::ProtocolFailed("The configured cipher suite is unavailable.".to_string())
        })
}

/// Generates a fresh signature key pair for the configured cipher suite.
///
/// # Returns
///
/// * `Result<(SignatureSecretKey, mls_rs_core::crypto::SignaturePublicKey), MlsError>` -
///   The new key pair.
///
/// # Errors
///
/// * `MlsError::ProtocolFailed` - If the cipher suite is unavailable or key
///   generation fails.
pub fn generate_signature_key_pair() -> Result<(SignatureSecretKey, SignaturePublicKey), MlsError> {
    cipher_suite_provider()?
        .signature_key_generate()
        .map_err(|error| MlsError::ProtocolFailed(error.to_string()))
}
