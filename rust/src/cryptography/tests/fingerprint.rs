#[cfg(test)]
mod tests {
    use lidory_crypto_core::signatures::fingerprint::safety_number;

    use crate::cryptography::mls::identity::fingerprint::FINGERPRINT_DOMAIN;

    /// A UUID lower than [`HIGHER_UUID`], so the order of the halves is known.
    const LOWER_UUID: &str = "01234567-89ab-4cde-8f01-23456789abcd";

    const HIGHER_UUID: &str = "fedcba98-7654-4321-8fed-cba987654321";

    /// Sorts after [`HIGHER_KEY`], and renders with [`LOWER_UUID`] a
    /// fingerprint that sorts after the higher user's, so putting the halves
    /// in the order of the keys or of the fingerprints renders another number
    /// than putting them in the order of the UUIDs.
    const LOWER_KEY: &[u8] = b"the lower user's signature public key";

    const HIGHER_KEY: &[u8] = b"the higher user's signature public key";

    /// The safety number of the shared vector, as seen from the lower user's
    /// device.
    fn number() -> String {
        safety_number(
            FINGERPRINT_DOMAIN,
            LOWER_UUID,
            LOWER_KEY,
            HIGHER_UUID,
            HIGHER_KEY,
        )
    }

    /// Pins the encoding both devices must reproduce, the order of the halves
    /// included. Changing it silently would leave every user who verified a
    /// contact looking at a number that no longer matches the one they marked.
    #[test]
    fn test_safety_number_known_answer() {
        assert_eq!(
            number(),
            "95006 99813 14865 14424 12827 08161 76732 68463 29070 36260 62956 56594"
        );
    }

    /// Pins the domain DuckCount's fingerprints are hashed under, which every
    /// safety number already compared depends on.
    #[test]
    fn test_the_domain_is_as_known_and_separates_numbers() {
        assert_eq!(FINGERPRINT_DOMAIN, b"DuckCount MLS identity fingerprint v1");

        assert_ne!(
            safety_number(
                b"another domain",
                LOWER_UUID,
                LOWER_KEY,
                HIGHER_UUID,
                HIGHER_KEY
            ),
            number()
        );
    }
}
