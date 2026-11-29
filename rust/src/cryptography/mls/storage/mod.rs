//! How much DuckCount's MLS groups may store. Their state is sealed and handed
//! to the host's [`MlsStore`](lidory_crypto_core::mls::storage::MlsStore) like
//! every other MLS record, see [`storage`](lidory_crypto_core::mls::storage).

pub mod group_state;
