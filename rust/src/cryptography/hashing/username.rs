//! Usernames: the one form a typed handle is normalized to, the rules it is
//! checked against, and its digest under a caller's domain.

use crate::cryptography::hashing::hash_with_domain;

/// What a username has to satisfy, beyond being made of ASCII letters and
/// digits alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsernameRules {
    /// The most characters a normalized username may have.
    pub maximum_length: usize,
    /// Whether a username has to start with a letter.
    pub must_start_with_letter: bool,
}

/// The first of the [`UsernameRules`] a username breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsernameViolation {
    /// Nothing but whitespace was typed.
    Empty,
    /// Longer than the maximum length once normalized.
    TooLong,
    /// Not starting with a letter, under rules that ask for one.
    MustStartWithLetter,
    /// Holding anything normalizing changes or drops.
    InvalidCharacter,
}

/// The form a username is compared and hashed in: lowercased, then stripped
/// of everything but ASCII letters and digits.
pub fn normalize_username(username: &str) -> String {
    username
        .to_lowercase()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect()
}

/// Checks `username`, as typed, against `rules`.
///
/// # Errors
///
/// * `UsernameViolation` - The first check it fails, in this order: empty,
///   too long once normalized, holding anything normalizing changes, then
///   not starting with a letter.
pub fn validate_username(username: &str, rules: &UsernameRules) -> Result<(), UsernameViolation> {
    // Checked on what was typed: normalizing drops every character that is not an
    // ASCII letter or digit, and "@" or "é" alone is not empty but invalid.
    if username.trim().is_empty() {
        return Err(UsernameViolation::Empty);
    }

    let normalized_username = normalize_username(username);

    if normalized_username.len() > rules.maximum_length {
        return Err(UsernameViolation::TooLong);
    }

    if username != normalized_username {
        return Err(UsernameViolation::InvalidCharacter);
    }

    if rules.must_start_with_letter {
        let first_character = username.chars().next().ok_or(UsernameViolation::Empty)?;

        if !first_character.is_ascii_alphabetic() {
            return Err(UsernameViolation::MustStartWithLetter);
        }
    }

    Ok(())
}

/// Hashes `username` under `domain` with [`hash_with_domain`].
///
/// The username is normalized first, and only what normalizing leaves of it
/// is checked against `rules` and hashed.
///
/// # Errors
///
/// * `UsernameViolation` - If the normalized username breaks `rules`, see
///   [`validate_username`].
pub fn hash_username(
    domain: &str,
    username: &str,
    rules: &UsernameRules,
) -> Result<String, UsernameViolation> {
    let normalized_username = normalize_username(username);

    validate_username(&normalized_username, rules)?;

    Ok(hash_with_domain(domain, normalized_username.as_bytes()))
}
