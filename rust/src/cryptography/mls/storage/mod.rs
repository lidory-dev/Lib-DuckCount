//! Persistence for the state of DuckCount's MLS groups, sealed and handed to
//! the host's [`MlsStore`](lidory_crypto_core::mls::storage::MlsStore) like
//! every other MLS record, see [`storage`](lidory_crypto_core::mls::storage).

pub mod group_state;
