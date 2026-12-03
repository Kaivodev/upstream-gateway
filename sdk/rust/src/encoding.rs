//! Byte codecs for protocol fields. Decoders require canonical Base64 spellings.
pub fn hex_decode(input: &[u8]) -> Option<Vec<u8>> {
    let (pairs, tail) = input.as_chunks::<2>();
    if !tail.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[hi, lo]| {
            let hi = char::from(hi).to_digit(16)?;
            let lo = char::from(lo).to_digit(16)?;
            Some((hi * 16 + lo) as u8)
        })
        .collect()
}

pub fn hex_encode(input: &[u8], upper: bool) -> String {
    let digits = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut text = String::new();
    for &byte in input {
        text.push(char::from(digits[usize::from(byte >> 4)]));
        text.push(char::from(digits[usize::from(byte & 15)]));
    }
    text
}

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode(input: &[u8], alphabet: &[u8; 64]) -> String {
    let mut text = String::new();
    let mut buffer = 0u16;
    let mut bits = 0;
    for &byte in input {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            text.push(char::from(alphabet[usize::from((buffer >> bits) & 63)]));
        }
    }
    if bits != 0 {
        text.push(char::from(
            alphabet[usize::from((buffer << (6 - bits)) & 63)],
        ));
    }
    text
}

pub fn base64_encode(input: &[u8]) -> String {
    let mut text = encode(input, STANDARD);
    match text.len() % 4 {
        2 => text.push_str("=="),
        3 => text.push('='),
        _ => (),
    }
    text
}

pub fn base64url_encode(input: &[u8]) -> String {
    encode(input, URL)
}

fn decode(input: &[u8], alphabet: &[u8; 64]) -> Option<Vec<u8>> {
    if input.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    let mut buffer = 0u16;
    let mut bits = 0;
    for &byte in input {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b if b == alphabet[62] => 62,
            b if b == alphabet[63] => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u16::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    (buffer & ((1 << bits) - 1) == 0).then_some(out)
}

pub fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(4) {
        return None;
    }
    let digits = input
        .strip_suffix(b"==")
        .or_else(|| input.strip_suffix(b"="))
        .unwrap_or(input);
    decode(digits, STANDARD)
}

pub fn base64url_decode(input: &[u8]) -> Option<Vec<u8>> {
    decode(input, URL)
}
