fn valid_amount(amount: &str) -> bool {
    (1..=78).contains(&amount.len())
        && amount.bytes().all(|b| b.is_ascii_digit())
        && (amount == "0" || !amount.starts_with('0'))
}
pub fn valid_money(amount: &str, currency: &str) -> bool {
    valid_amount(amount)
        && (3..=12).contains(&currency.len())
        && currency.as_bytes()[0].is_ascii_uppercase()
        && currency
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// Reject excess precision, including discarded zeroes. The wire amount is canonical.
pub fn parse_decimal(text: &str, scale: u8) -> Option<String> {
    if scale > 36 {
        return None;
    }
    let (whole, fraction) = match text.split_once('.') {
        Some((_, "")) => return None,
        Some(pair) => pair,
        None => (text, ""),
    };
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
        || fraction.len() > usize::from(scale)
    {
        return None;
    }
    let significant = whole.trim_start_matches('0');
    if significant.len() + usize::from(scale) > 78 {
        return None;
    }
    let mut digits = format!("{significant}{fraction}");
    digits.extend(std::iter::repeat_n(
        '0',
        usize::from(scale) - fraction.len(),
    ));
    let digits = digits.trim_start_matches('0');
    (digits.len() <= 78).then(|| if digits.is_empty() { "0" } else { digits }.into())
}
pub fn format_decimal(amount: &str, scale: u8) -> Option<String> {
    if !valid_amount(amount) || scale > 36 {
        return None;
    }
    if scale == 0 {
        return Some(amount.into());
    }
    let mut text = format!("{amount:0>width$}", width = usize::from(scale) + 1);
    text.insert(text.len() - usize::from(scale), '.');
    Some(text)
}
