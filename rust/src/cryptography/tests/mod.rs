mod authentication;
mod encryption;
mod fingerprint;
mod group_expense;
mod group_expense_id;
mod group_information;
mod group_uuid;
mod hashing;
mod keys;
mod mls;
mod one_time_expense;
mod one_time_expense_id;
mod password;
mod profile;
mod username;
mod wire_sizes;

/// `bytes` in lowercase hexadecimal, the form known answers are pinned in.
#[cfg(test)]
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The bytes `digits`, lowercase hexadecimal, spell.
#[cfg(test)]
fn from_hex(digits: &str) -> Vec<u8> {
    (0..digits.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&digits[index..index + 2], 16).unwrap())
        .collect()
}
