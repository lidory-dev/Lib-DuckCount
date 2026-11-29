//! Signatures under the one cipher suite this library speaks, over what is
//! not an MLS message, and fingerprints of the keys they are checked under,
//! with no product's labels or domains of their own: each caller passes its
//! own.

pub mod error;
pub mod fingerprint;
pub mod sign_content;
pub mod suite;
