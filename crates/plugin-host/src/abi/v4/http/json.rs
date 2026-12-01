//! Locate placements in the original JSON tokens. Serde validates the complete
//! document first. Walking its tokens retains offsets, duplicate members and
//! arbitrary JSON numbers without materializing or re-encoding the document.
use super::{
    BAD, Check, Edit, Edits, Manifest, Placement, braces, marker, opaque_body, placeholder,
};
use std::collections::BTreeSet;
use std::fmt::Write;

enum Container {
    Object(BTreeSet<String>),
    Array(usize),
}

pub(super) fn edits<'a>(m: &'a Manifest, body: &[u8]) -> Check<Edits<'a>> {
    if serde_json::from_slice::<serde::de::IgnoredAny>(body).is_err() {
        return opaque_body(body);
    }
    // IgnoredAny skips UTF-8 and surrogate checks in strings. Apply placement
    // errors only after all strings have decoded successfully.
    let mut valid = true;
    let mut stack = vec![];
    let mut path = String::new();
    let mut edits = Vec::new();
    let mut pos = 0;
    while pos < body.len() {
        match body[pos] {
            b'{' => stack.push((path.len(), Container::Object(BTreeSet::new()))),
            b'[' => {
                stack.push((path.len(), Container::Array(0)));
                path.push_str("/0");
            }
            b'}' | b']' => path.truncate(stack.pop().ok_or(BAD)?.0),
            b',' => {
                let (len, container) = stack.last_mut().ok_or(BAD)?;
                path.truncate(*len);
                if let Container::Array(index) = container {
                    *index += 1;
                    write!(path, "/{index}").unwrap();
                }
            }
            b'"' => {
                let start = pos;
                let mut token =
                    serde_json::Deserializer::from_slice(&body[pos..]).into_iter::<String>();
                let Some(Ok(value)) = token.next() else {
                    return opaque_body(body);
                };
                pos += token.byte_offset();
                while body.get(pos).is_some_and(u8::is_ascii_whitespace) {
                    pos += 1;
                }
                if body.get(pos) == Some(&b':') {
                    let Some((_, Container::Object(keys))) = stack.last_mut() else {
                        return Err(BAD);
                    };
                    valid &= !marker(value.as_bytes());
                    path.push('/');
                    for ch in value.chars() {
                        match ch {
                            '~' => path.push_str("~0"),
                            '/' => path.push_str("~1"),
                            c => path.push(c),
                        }
                    }
                    valid &= keys.insert(value);
                } else {
                    let mut declared = false;
                    let mut used = false;
                    for p in &m.secret_placements {
                        let Placement::Json {
                            pointer,
                            credential,
                        } = p
                        else {
                            continue;
                        };
                        if pointer != &path {
                            continue;
                        }
                        declared = true;
                        if value == placeholder(credential) {
                            let end = start + token.byte_offset();
                            valid &= &body[start + 1..end - 1] == value.as_bytes();
                            edits.push(Edit {
                                at: start..end,
                                key: credential,
                            });
                            used = true;
                            break;
                        }
                    }
                    if !used && (marker(value.as_bytes()) || declared && braces(value.as_bytes())) {
                        valid = false;
                    }
                }
                continue;
            }
            _ => (),
        }
        pos += 1;
    }
    valid.then_some(edits).ok_or(BAD)
}
