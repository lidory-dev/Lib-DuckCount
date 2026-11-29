use lidory_crypto_core::opaque::OpaqueProfile;
#[cfg(doc)]
use lidory_crypto_core::opaque::registration;

pub(crate) mod login;
pub(crate) mod password_change;
pub(crate) mod reauth;

/// What both sides mix into the transcript of every login, re-authentications
/// included, so that one only completes between two ends that agree on this
/// protocol and its configuration: a new cipher suite moves it to `v2`, and an
/// end still on the old one cannot finish a login.
///
/// It never goes over the wire. DuckCount-API holds the same string, and a
/// difference between the two fails every login the way a wrong password does.
pub(crate) const LOGIN_CONTEXT: &[u8] = b"duckcount:opaque:v1";

/// DuckCount's logins, under [LOGIN_CONTEXT].
pub(crate) const DUCKCOUNT_OPAQUE: OpaqueProfile = OpaqueProfile {
    login_context: LOGIN_CONTEXT,
};
