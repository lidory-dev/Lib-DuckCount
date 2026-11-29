//! How many one-time key packages DuckCount's clients generate at once, see
//! [`generate_key_packages`](lidory_crypto_core::mls::key_package::generate_key_packages::generate_key_packages).

/// Largest batch of one-time key packages the DuckCount API accepts in a single
/// publication. Larger requests are rejected outright, so the batch is clamped
/// to it rather than left to fail at the network layer.
pub const MAX_ONE_TIME_KEY_PACKAGES_PER_PUBLICATION: u32 = 100;
