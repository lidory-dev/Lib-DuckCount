#[cfg(test)]
mod tests {
    use lidory_crypto_core::signatures::error::MlsError;
    use lidory_crypto_core::signatures::sign_content::{self, labelled, sign_labelled};
    use lidory_crypto_core::signatures::suite::generate_signature_key_pair;
    use mls_rs_core::crypto::{SignaturePublicKey, SignatureSecretKey};
    use uuid::Uuid;

    use crate::cryptography::mls::one_time_expense::{
        self, OneTimeExpenseBeneficiary, OneTimeExpenseManifest, OneTimeExpenseSettledMark,
        SealedValue, in_signed_order, verify_one_time_expense,
        verify_one_time_expense_settled_mark,
    };
    use crate::cryptography::tests::to_hex;

    /// The creditor the known answers below are signed as.
    const SIGNER_UUID: &str = "01234567-89ab-4cde-8f01-23456789abcd";

    /// Signs `manifest` as `creditor_uuid`, whose MLS signature private key is
    /// `secret_key`, as a client signs it as its user.
    fn sign(
        secret_key: &SignatureSecretKey,
        creditor_uuid: &str,
        manifest: OneTimeExpenseManifest,
    ) -> Result<Vec<u8>, MlsError> {
        sign_labelled(
            secret_key,
            one_time_expense::LABEL,
            creditor_uuid,
            &in_signed_order(manifest),
        )
    }

    /// Signs `mark` as `creditor_uuid`, whose MLS signature private key is
    /// `secret_key`, as a client signs it as its user.
    fn sign_settled_mark(
        secret_key: &SignatureSecretKey,
        creditor_uuid: &str,
        mark: OneTimeExpenseSettledMark,
    ) -> Result<Vec<u8>, MlsError> {
        sign_labelled(
            secret_key,
            one_time_expense::SETTLED_MARK_LABEL,
            creditor_uuid,
            &mark,
        )
    }

    struct Creditor {
        uuid: String,
        secret_key: SignatureSecretKey,
        public_key: SignaturePublicKey,
    }

    impl Creditor {
        fn new() -> Self {
            let (secret_key, public_key) = generate_signature_key_pair().unwrap();

            Creditor {
                uuid: Uuid::new_v4().to_string(),
                secret_key,
                public_key,
            }
        }

        fn sign(&self, manifest: &OneTimeExpenseManifest) -> Vec<u8> {
            sign(&self.secret_key, &self.uuid, manifest.clone()).unwrap()
        }

        fn verifies(&self, manifest: &OneTimeExpenseManifest, signature: &[u8]) -> bool {
            verify_one_time_expense(
                self.uuid.clone(),
                self.public_key.to_vec(),
                manifest.clone(),
                signature.to_vec(),
            )
        }
    }

    fn sealed(label: &str) -> SealedValue {
        SealedValue {
            nonce: format!("{label} nonce").into_bytes(),
            ciphertext: format!("{label} ciphertext").into_bytes(),
        }
    }

    fn beneficiary(user_uuid: &str) -> OneTimeExpenseBeneficiary {
        OneTimeExpenseBeneficiary {
            user_uuid: user_uuid.to_string(),
            share: sealed(&format!("{user_uuid} share")),
            is_share_fixed: sealed(&format!("{user_uuid} is_share_fixed")),
            share_percentage: sealed(&format!("{user_uuid} share_percentage")),
            share_weight: sealed(&format!("{user_uuid} share_weight")),
        }
    }

    /// One way of tampering with a signed version.
    type Change = fn(&mut OneTimeExpenseManifest);

    fn manifest() -> OneTimeExpenseManifest {
        OneTimeExpenseManifest {
            revision: 3,
            title: sealed("title"),
            description: sealed("description"),
            amount: sealed("amount"),
            currency: sealed("currency"),
            timestamp: sealed("timestamp"),
            beneficiaries: vec![beneficiary("bob"), beneficiary("carol")],
        }
    }

    #[test]
    fn test_a_signed_version_verifies() {
        let alice = Creditor::new();
        let manifest = manifest();

        let signature = alice.sign(&manifest);

        assert!(alice.verifies(&manifest, &signature));
    }

    /// Pins the bytes a version is signed over: its label, then the
    /// creditor's UUID and every sealed field in order, as MLS encodes them,
    /// the beneficiaries in UUID order whatever order they come in. Changing
    /// any of it leaves every version signed so far failing to verify.
    #[test]
    fn test_a_version_is_signed_over_known_bytes() {
        assert_eq!(one_time_expense::LABEL, b"DuckCount 1.0 OneTimeExpense");

        let signed = labelled(one_time_expense::LABEL, SIGNER_UUID, &manifest()).unwrap();

        assert_eq!(
            to_hex(&signed),
            concat!(
                "1c4475636b436f756e7420312e30204f6e6554696d65457870656e7365428a24",
                "30313233343536372d383961622d346364652d386630312d3233343536373839",
                "6162636400000000000000030b7469746c65206e6f6e6365107469746c652063",
                "697068657274657874116465736372697074696f6e206e6f6e63651664657363",
                "72697074696f6e20636970686572746578740c616d6f756e74206e6f6e636511",
                "616d6f756e7420636970686572746578740e63757272656e6379206e6f6e6365",
                "1363757272656e637920636970686572746578740f74696d657374616d70206e",
                "6f6e63651474696d657374616d70206369706865727465787441ae03626f620f",
                "626f62207368617265206e6f6e636514626f6220736861726520636970686572",
                "7465787418626f622069735f73686172655f6669786564206e6f6e63651d626f",
                "622069735f73686172655f666978656420636970686572746578741a626f6220",
                "73686172655f70657263656e74616765206e6f6e63651f626f62207368617265",
                "5f70657263656e74616765206369706865727465787416626f62207368617265",
                "5f776569676874206e6f6e63651b626f622073686172655f7765696768742063",
                "697068657274657874056361726f6c116361726f6c207368617265206e6f6e63",
                "65166361726f6c20736861726520636970686572746578741a6361726f6c2069",
                "735f73686172655f6669786564206e6f6e63651f6361726f6c2069735f736861",
                "72655f666978656420636970686572746578741c6361726f6c2073686172655f",
                "70657263656e74616765206e6f6e6365216361726f6c2073686172655f706572",
                "63656e746167652063697068657274657874186361726f6c2073686172655f77",
                "6569676874206e6f6e63651d6361726f6c2073686172655f7765696768742063",
                "697068657274657874",
            )
        );

        let mut unsorted = manifest();
        unsorted.beneficiaries.reverse();

        let (secret_key, public_key) = generate_signature_key_pair().unwrap();
        let signature = sign(&secret_key, SIGNER_UUID, unsorted).unwrap();

        assert!(sign_content::verifies(
            public_key.to_vec(),
            &signature,
            &signed
        ));
    }

    #[test]
    fn test_the_order_the_server_lists_beneficiaries_in_does_not_matter() {
        let alice = Creditor::new();
        let manifest = manifest();
        let signature = alice.sign(&manifest);

        let mut reordered = manifest.clone();
        reordered.beneficiaries.reverse();

        assert!(alice.verifies(&reordered, &signature));
    }

    #[test]
    fn test_any_change_to_a_signed_version_is_refused() {
        let alice = Creditor::new();
        let signature = alice.sign(&manifest());

        let changes: Vec<(&str, Change)> = vec![
            ("an older revision", |m| m.revision = 2),
            ("the title's ciphertext", |m| m.title.ciphertext.push(0)),
            ("the title's nonce", |m| m.title.nonce.push(0)),
            ("the description", |m| m.description = sealed("other")),
            ("the amount", |m| m.amount = sealed("other")),
            ("the currency", |m| m.currency = sealed("other")),
            ("the timestamp", |m| m.timestamp = sealed("other")),
            ("the title and description swapped", |m| {
                std::mem::swap(&mut m.title, &mut m.description)
            }),
            ("a share", |m| m.beneficiaries[0].share = sealed("other")),
            ("a fixed-share flag", |m| {
                m.beneficiaries[0].is_share_fixed = sealed("other")
            }),
            ("a share's percentage", |m| {
                m.beneficiaries[0].share_percentage = sealed("other")
            }),
            ("a share's weight", |m| {
                m.beneficiaries[0].share_weight = sealed("other")
            }),
            ("two shares swapped", |m| {
                let first = m.beneficiaries[0].share.clone();
                m.beneficiaries[0].share = m.beneficiaries[1].share.clone();
                m.beneficiaries[1].share = first;
            }),
            ("a beneficiary renamed", |m| {
                m.beneficiaries[0].user_uuid = "mallory".to_string()
            }),
            ("a beneficiary dropped", |m| {
                m.beneficiaries.pop();
            }),
            ("a beneficiary added", |m| {
                m.beneficiaries.push(beneficiary("mallory"))
            }),
        ];

        for (change, apply) in changes {
            let mut changed = manifest();
            apply(&mut changed);

            assert!(
                !alice.verifies(&changed, &signature),
                "{change} must not verify"
            );
        }
    }

    #[test]
    fn test_a_version_is_refused_under_another_creditor() {
        let alice = Creditor::new();
        let signature = alice.sign(&manifest());

        // The server naming someone else as the creditor, with Alice's key.
        assert!(!verify_one_time_expense(
            Uuid::new_v4().to_string(),
            alice.public_key.to_vec(),
            manifest(),
            signature,
        ));
    }

    #[test]
    fn test_a_participant_cannot_sign_for_the_creditor() {
        // Carol holds the expense key and so can seal any version she likes,
        // but she signs with her own key, not Alice's.
        let alice = Creditor::new();
        let carol = Creditor::new();

        let forged = sign(&carol.secret_key, &alice.uuid, manifest()).unwrap();

        assert!(!alice.verifies(&manifest(), &forged));
    }

    #[test]
    fn test_malformed_keys_and_signatures_are_refused() {
        let alice = Creditor::new();
        let signature = alice.sign(&manifest());

        assert!(!alice.verifies(&manifest(), &[]));
        assert!(!alice.verifies(&manifest(), &signature[1..]));

        for key in [Vec::new(), vec![0; 3], vec![0; 32]] {
            assert!(!verify_one_time_expense(
                alice.uuid.clone(),
                key,
                manifest(),
                signature.clone(),
            ));
        }
    }

    fn settled_mark() -> OneTimeExpenseSettledMark {
        OneTimeExpenseSettledMark {
            expense_uuid: Uuid::new_v4().to_string(),
            marked_at: 1_760_400_000_000,
            is_settled: true,
        }
    }

    impl Creditor {
        fn sign_mark(&self, mark: &OneTimeExpenseSettledMark) -> Vec<u8> {
            sign_settled_mark(&self.secret_key, &self.uuid, mark.clone()).unwrap()
        }

        fn verifies_mark(&self, mark: &OneTimeExpenseSettledMark, signature: &[u8]) -> bool {
            verify_one_time_expense_settled_mark(
                self.uuid.clone(),
                self.public_key.to_vec(),
                mark.clone(),
                signature.to_vec(),
            )
        }
    }

    /// One way of tampering with a signed mark.
    type MarkChange = fn(&mut OneTimeExpenseSettledMark);

    #[test]
    fn test_a_signed_settled_mark_verifies() {
        let alice = Creditor::new();
        let mark = settled_mark();

        assert!(alice.verifies_mark(&mark, &alice.sign_mark(&mark)));
    }

    /// Pins the bytes a settled mark is signed over: its label, then the
    /// creditor's UUID and every field in order, as MLS encodes them.
    /// Changing any of it leaves every mark signed so far failing to verify.
    #[test]
    fn test_a_settled_mark_is_signed_over_known_bytes() {
        assert_eq!(
            one_time_expense::SETTLED_MARK_LABEL,
            b"DuckCount 1.0 OneTimeExpenseSettledMark"
        );

        let mark = OneTimeExpenseSettledMark {
            expense_uuid: "8d1e5823-c00c-83b7-8212-500089e3b975".to_string(),
            marked_at: 1_760_400_000_000,
            is_settled: true,
        };

        let signed = labelled(one_time_expense::SETTLED_MARK_LABEL, SIGNER_UUID, &mark).unwrap();

        assert_eq!(
            to_hex(&signed),
            concat!(
                "274475636b436f756e7420312e30204f6e6554696d65457870656e7365536574",
                "746c65644d61726b40532430313233343536372d383961622d346364652d3866",
                "30312d3233343536373839616263642438643165353832332d633030632d3833",
                "62372d383231322d35303030383965336239373500000199e004440001",
            )
        );

        let (secret_key, public_key) = generate_signature_key_pair().unwrap();
        let signature = sign_settled_mark(&secret_key, SIGNER_UUID, mark).unwrap();

        assert!(sign_content::verifies(
            public_key.to_vec(),
            &signature,
            &signed
        ));
    }

    #[test]
    fn test_any_change_to_a_signed_settled_mark_is_refused() {
        let alice = Creditor::new();
        let mark = settled_mark();
        let signature = alice.sign_mark(&mark);

        let changes: Vec<(&str, MarkChange)> = vec![
            ("another expense", |m| {
                m.expense_uuid = Uuid::new_v4().to_string()
            }),
            ("an earlier time", |m| m.marked_at -= 1),
            ("a later time", |m| m.marked_at += 1),
            ("the flag flipped", |m| m.is_settled = !m.is_settled),
        ];

        for (change, apply) in changes {
            let mut changed = mark.clone();
            apply(&mut changed);

            assert!(
                !alice.verifies_mark(&changed, &signature),
                "{change} must not verify"
            );
        }
    }

    #[test]
    fn test_a_settled_mark_is_refused_under_another_creditor() {
        let alice = Creditor::new();
        let mark = settled_mark();
        let signature = alice.sign_mark(&mark);

        assert!(!verify_one_time_expense_settled_mark(
            Uuid::new_v4().to_string(),
            alice.public_key.to_vec(),
            mark,
            signature,
        ));
    }

    #[test]
    fn test_a_participant_cannot_mark_an_expense_settled_for_the_creditor() {
        // Carol holds the expense key, so she can seal a mark, but she signs it
        // with her own key, not Alice's.
        let alice = Creditor::new();
        let carol = Creditor::new();
        let mark = settled_mark();

        let forged = sign_settled_mark(&carol.secret_key, &alice.uuid, mark.clone()).unwrap();

        assert!(!alice.verifies_mark(&mark, &forged));
    }

    #[test]
    fn test_malformed_settled_mark_keys_and_signatures_are_refused() {
        let alice = Creditor::new();
        let mark = settled_mark();
        let signature = alice.sign_mark(&mark);

        assert!(!alice.verifies_mark(&mark, &[]));
        assert!(!alice.verifies_mark(&mark, &signature[1..]));

        for key in [Vec::new(), vec![0; 3], vec![0; 32]] {
            assert!(!verify_one_time_expense_settled_mark(
                alice.uuid.clone(),
                key,
                mark.clone(),
                signature.clone(),
            ));
        }
    }
}
