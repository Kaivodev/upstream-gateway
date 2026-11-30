//! Money, time, strict JSON and form encoding as ABI v3 defines them. The form, JSON
//! and time files are the v3 SDK's, so the host does not depend on the SDK crate.
pub mod form;
pub mod json;
pub mod time;

pub fn valid_money(amount: &str, currency: &str) -> bool {
    (1..=78).contains(&amount.len())
        && amount.bytes().all(|b| b.is_ascii_digit())
        && (amount == "0" || !amount.starts_with('0'))
        && (3..=12).contains(&currency.len())
        && currency.as_bytes()[0].is_ascii_uppercase()
        && currency
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}
