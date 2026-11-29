#[cfg(test)]
mod tests {
    use sha3::{Digest, Sha3_256};

    use crate::cryptography::hashing::derived_uuid::is_derived_from;
    use crate::cryptography::hashing::group_id::{nonce_group_id, server_group_id};
    use crate::cryptography::hashing::hash_with_domain;
    use crate::cryptography::hashing::username::{
        UsernameRules, UsernameViolation, hash_username, validate_username,
    };

    const RULES: UsernameRules = UsernameRules {
        maximum_length: 32,
        must_start_with_letter: true,
    };

    #[test]
    fn test_hash_with_domain_known_answer() {
        assert_eq!(
            hash_with_domain("test:domain:v1:", b"value"),
            "b29d511fda38857d6d983675caf0418473992ff5d0275d0a1aa5754153d96639\
             268650fd0fcfa87ceb23cc2bd632b8ac0dcafcae6932aa3eb7215f91833c4e85"
        );
    }

    /// Nothing is hashed between the domain and the value: where one ends is
    /// for the domain to mark, as DuckCount's do with a trailing colon.
    #[test]
    fn test_hash_with_domain_hashes_the_domain_then_the_value_alone() {
        assert_eq!(hash_with_domain("a", b"bc"), hash_with_domain("ab", b"c"));
    }

    #[test]
    fn test_group_ids_hash_the_domain_then_the_value_alone() {
        let expected = Sha3_256::digest(b"domainvalue").to_vec();

        assert_eq!(server_group_id(b"domain", "value"), expected);
        assert_eq!(nonce_group_id(b"domain", b"value"), expected);
    }

    #[test]
    fn test_the_rules_set_the_maximum_length() {
        let rules = UsernameRules {
            maximum_length: 5,
            ..RULES
        };

        assert_eq!(validate_username("alice", &rules), Ok(()));
        assert_eq!(
            validate_username("alicia", &rules),
            Err(UsernameViolation::TooLong)
        );
    }

    #[test]
    fn test_the_rules_may_let_a_username_start_with_a_digit() {
        let rules = UsernameRules {
            must_start_with_letter: false,
            ..RULES
        };

        assert_eq!(
            validate_username("42alice", &RULES),
            Err(UsernameViolation::MustStartWithLetter)
        );
        assert_eq!(validate_username("42alice", &rules), Ok(()));
    }

    /// The first check a username fails is the one reported: empty, too long
    /// once normalized, any character normalizing changes, then the first
    /// character.
    #[test]
    fn test_a_username_is_checked_in_a_fixed_order() {
        assert_eq!(
            validate_username("  ", &RULES),
            Err(UsernameViolation::Empty)
        );
        assert_eq!(
            validate_username(&"ALICE ".repeat(7), &RULES),
            Err(UsernameViolation::TooLong)
        );
        assert_eq!(
            validate_username("42Alice", &RULES),
            Err(UsernameViolation::InvalidCharacter)
        );
        assert_eq!(
            validate_username("42alice", &RULES),
            Err(UsernameViolation::MustStartWithLetter)
        );
    }

    /// Only what normalizing leaves of a username is checked and hashed.
    #[test]
    fn test_a_username_is_hashed_as_what_normalizing_leaves() {
        assert_eq!(
            hash_username("test:username:v1:", "  Alice@Example ", &RULES),
            Ok(hash_with_domain("test:username:v1:", b"aliceexample"))
        );
        assert_eq!(
            hash_username("test:username:v1:", "42 Alice", &RULES),
            Err(UsernameViolation::MustStartWithLetter)
        );
    }

    #[test]
    fn test_a_uuid_is_derived_from_its_creator_and_nonce() {
        let uuid = "8d1e5823-c00c-83b7-8212-500089e3b975";
        let creator_uuid = "01234567-89ab-4cde-8f01-23456789abcd";
        let nonce = (0..16).collect::<Vec<u8>>();

        assert!(is_derived_from(uuid, creator_uuid, &nonce));
        assert!(!is_derived_from(uuid, creator_uuid, &nonce[..15]));
        assert!(!is_derived_from(&uuid.to_uppercase(), creator_uuid, &nonce));
        assert!(!is_derived_from(uuid, "not a uuid", &nonce));
    }
}
