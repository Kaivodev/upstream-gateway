//! Locate bytes by syntax and retain their offsets in the original HTTP field.
use super::*;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::ops::Range;

#[derive(Clone, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Location {
    Header {
        header: String,
        index: Option<usize>,
        #[serde(default, deserialize_with = "header_prefix")]
        prefix: Option<String>,
    },
    Body {
        body: bool,
    },
    Query {
        query: bool,
    },
    Json {
        json: String,
    },
    Form {
        form: String,
        index: Option<usize>,
        #[serde(default)]
        query: bool,
        json: Option<String>,
    },
}

fn header_prefix<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    let s = String::deserialize(d)?;
    if (1..=64).contains(&s.len()) && s.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        Ok(Some(s))
    } else {
        Err(serde::de::Error::custom("invalid header prefix"))
    }
}

// RawValue borrows the original input, including numeric spelling and internal
// whitespace. Decoded member names must be unique, even outside the selected path.
struct Members<'a>(BTreeMap<String, &'a RawValue>);
impl<'de> Deserialize<'de> for Members<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Members<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut fields = BTreeMap::new();
                while let Some((k, v)) = map.next_entry()? {
                    if fields.insert(k, v).is_some() {
                        return Err(serde::de::Error::custom("duplicate wire field"));
                    }
                }
                Ok(Members(fields))
            }
        }
        d.deserialize_map(Visitor)
    }
}
pub fn parse_json(bytes: &[u8]) -> Result<Value> {
    fn visit(raw: &RawValue, depth: usize) -> Result<Value> {
        ensure!(depth <= 64);
        Ok(match raw.get().as_bytes().first() {
            Some(b'{') => {
                let fields = serde_json::from_str::<Members>(raw.get())?.0;
                let mut result = serde_json::Map::new();
                for (k, v) in fields {
                    result.insert(k, visit(v, depth + 1)?);
                }
                Value::Object(result)
            }
            Some(b'[') => Value::Array(
                serde_json::from_str::<Vec<&RawValue>>(raw.get())?
                    .into_iter()
                    .map(|v| visit(v, depth + 1))
                    .collect::<Result<_>>()?,
            ),
            _ => serde_json::from_str(raw.get())?,
        })
    }
    ensure!(bytes.len() <= 1 << 20);
    visit(serde_json::from_slice(bytes)?, 0)
}

fn json_span(bytes: &[u8], pointer: &str) -> Result<Range<usize>> {
    parse_json(bytes)?;
    let mut raw: &RawValue = serde_json::from_slice(bytes)?;
    if !pointer.is_empty() {
        for segment in pointer.strip_prefix('/').context("pointer")?.split('/') {
            ensure!(!segment.replace("~0", "").replace("~1", "").contains('~'));
            let k = segment.replace("~1", "/").replace("~0", "~");
            raw = if raw.get().starts_with('[') {
                let i = k.parse::<usize>()?;
                ensure!(k == i.to_string());
                *serde_json::from_str::<Vec<&RawValue>>(raw.get())?
                    .get(i)
                    .context("index")?
            } else {
                *serde_json::from_str::<BTreeMap<String, &RawValue>>(raw.get())?
                    .get(&k)
                    .context("member")?
            };
        }
    }
    let start = raw.get().as_ptr() as usize - bytes.as_ptr() as usize;
    Ok(start..start + raw.get().len())
}

pub fn unescape(b: &[u8]) -> Result<(Vec<u8>, Vec<usize>)> {
    let mut out = Vec::new();
    let mut positions = Vec::new();
    let mut i = 0;
    while i < b.len() {
        positions.push(i);
        let c = match b[i] {
            b'%' => {
                let pair = b.get(i + 1..i + 3).context("form escape")?;
                ensure!(pair.iter().all(u8::is_ascii_hexdigit));
                i += 2;
                u8::from_str_radix(std::str::from_utf8(pair)?, 16)?
            }
            b'+' => b' ',
            c => c,
        };
        out.push(c);
        i += 1;
    }
    positions.push(i);
    Ok((out, positions))
}
fn escape(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &c in bytes {
        if c.is_ascii_alphanumeric() || b"-._~".contains(&c) {
            out.push(c)
        } else {
            out.extend(format!("%{c:02X}").bytes())
        }
    }
    out
}

pub struct FormField<'a> {
    pub wire_pair: &'a [u8],
    pub name: Vec<u8>,
    pub value: Vec<u8>,
    // Map offsets in the decoded value back to the captured representation.
    positions: Vec<usize>,
}
pub fn fields(b: &[u8]) -> Result<Vec<FormField<'_>>> {
    let mut out = Vec::new();
    let mut start = 0;
    for pair in b.split(|c| *c == b'&') {
        let eq = pair.iter().position(|c| *c == b'=').context("form pair")?;
        let (value, mut positions) = unescape(&pair[eq + 1..])?;
        for pos in &mut positions {
            *pos += start + eq + 1;
        }
        out.push(FormField {
            wire_pair: pair,
            name: unescape(&pair[..eq])?.0,
            value,
            positions,
        });
        start += pair.len() + 1;
    }
    Ok(out)
}

pub struct Field {
    bytes: Vec<u8>,
    span: Range<usize>,
    pub selected: Vec<u8>,
    content: Option<Range<usize>>,
    whole_query: bool,
    json: bool,
    form: bool,
}
impl Location {
    fn member<'a>(&self, msg: &'a mut Value) -> Result<(&'a mut Value, bool)> {
        match self {
            Self::Header {
                header,
                index,
                prefix,
            } => {
                let headers = msg["headers"].as_object_mut().context("headers")?;
                let member = if prefix.is_some() {
                    let mut matches = headers
                        .iter_mut()
                        .filter(|(k, _)| k.eq_ignore_ascii_case(header));
                    let value = matches.next().map(|(_, v)| v);
                    ensure!(matches.next().is_none(), "ambiguous header");
                    value
                } else {
                    headers.get_mut(header)
                };
                let values = member.and_then(Value::as_array_mut).context("header")?;
                ensure!(index.is_some() || values.len() == 1);
                Ok((
                    values.get_mut(index.unwrap_or(0)).context("header index")?,
                    false,
                ))
            }
            Self::Query { query: true } | Self::Form { query: true, .. } => {
                Ok((msg.get_mut("raw_query").context("query")?, true))
            }
            Self::Body { body: false } | Self::Query { query: false } => bail!("selector"),
            _ => Ok((msg.get_mut("body").context("body")?, true)),
        }
    }
    pub fn read(&self, msg: &mut Value) -> Result<Field> {
        let (member, b64) = self.member(msg)?;
        let text = member.as_str().context("wire bytes")?;
        let bytes = if b64 {
            BASE64_STANDARD.decode(text)?
        } else {
            text.as_bytes().to_vec()
        };
        let (span, selected, json, form, content) = match self {
            Self::Header {
                header,
                prefix: Some(prefix),
                ..
            } => {
                ensure!(plugin_host::package::token(header), "invalid header name");
                let remainder = bytes
                    .strip_prefix(prefix.as_bytes())
                    .with_context(|| Detail::HeaderPrefix(header.clone()))?;
                (
                    prefix.len()..bytes.len(),
                    remainder.to_vec(),
                    false,
                    false,
                    None,
                )
            }
            Self::Json { json } => {
                let span = json_span(&bytes, json)?;
                let value = bytes[span.clone()].to_vec();
                (
                    span.clone(),
                    value,
                    true,
                    false,
                    Some(span.start + 1..span.end.saturating_sub(1)),
                )
            }
            Self::Form {
                form, json, index, ..
            } => {
                let mut iter = fields(&bytes)?
                    .into_iter()
                    .filter(|f| f.name == form.as_bytes());
                let f = iter.nth(index.unwrap_or(0)).context("form field")?;
                ensure!(index.is_some() || iter.next().is_none());
                let s = match json {
                    Some(p) => json_span(&f.value, p)?,
                    None => 0..f.value.len(),
                };
                (
                    f.positions[s.start]..f.positions[s.end],
                    f.value[s.clone()].to_vec(),
                    json.is_some(),
                    true,
                    (json.is_some() && s.len() >= 2)
                        .then(|| f.positions[s.start + 1]..f.positions[s.end - 1]),
                )
            }
            _ => (0..bytes.len(), bytes.clone(), false, false, None),
        };
        Ok(Field {
            bytes,
            content,
            whole_query: matches!(self, Self::Query { .. }),
            span,
            selected,
            json,
            form,
        })
    }
    pub fn marker(&self, id: usize) -> Result<String> {
        Ok(match self {
            Self::Json { .. } => format!("{{{{slot:{id}:json}}}}"),
            Self::Query { .. } | Self::Form { .. } => format!("{{{{slot:{id}:query}}}}"),
            _ => format!("{{{{slot:{id}}}}}"),
        })
    }
    pub fn replace(&self, msg: &mut Value, f: Field, value: &[u8], marker: bool) -> Result<()> {
        let replacement = if f.form && !marker {
            escape(value)
        } else {
            value.to_vec()
        };
        let mut bytes = f.bytes;
        let span = if marker {
            f.content.unwrap_or(f.span)
        } else {
            f.span
        };
        bytes.splice(span, replacement);
        let (member, b64) = self.member(msg)?;
        *member = if b64 {
            BASE64_STANDARD.encode(bytes)
        } else {
            String::from_utf8(bytes)?
        }
        .into();
        Ok(())
    }
}
impl Field {
    pub fn value(&self) -> Result<Value> {
        if self.json {
            Ok(serde_json::from_slice(&self.selected)?)
        } else {
            Ok(std::str::from_utf8(&self.selected)?.into())
        }
    }
    pub fn material(&self) -> Result<Vec<u8>> {
        if self.json {
            Ok(serde_json::from_slice::<String>(&self.selected)?.into_bytes())
        } else if self.whole_query {
            Ok(unescape(&self.selected)?.0)
        } else {
            Ok(self.selected.clone())
        }
    }
    pub fn replacement(&self, v: &Value) -> Result<Vec<u8>> {
        if self.json {
            Ok(serde_json::to_vec(v)?)
        } else {
            Ok(v.as_str().context("field type")?.as_bytes().to_vec())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_prefix_selects_and_replaces_only_the_indexed_remainder() -> Result<()> {
        let mut message = json!({"headers":{"rb-signature":["other", "Scheme value"]}});
        let at: Location =
            serde_json::from_value(json!({"header":"Rb-Signature","index":1,"prefix":"Scheme "}))?;
        let field = at.read(&mut message)?;
        assert_eq!(field.material()?, b"value");
        at.replace(&mut message, field, at.marker(0)?.as_bytes(), true)?;
        assert_eq!(
            message["headers"]["rb-signature"],
            json!(["other", "Scheme {{slot:0}}"])
        );
        Ok(())
    }

    #[test]
    fn header_prefix_refuses_names_that_differ_only_by_case() -> Result<()> {
        let mut message =
            json!({"headers":{"Rb-Signature":["Scheme a"],"rb-signature":["Scheme b"]}});
        let at: Location =
            serde_json::from_value(json!({"header":"rb-signature","prefix":"Scheme "}))?;
        let error = at
            .read(&mut message)
            .err()
            .context("ambiguous header accepted")?;
        ensure!(
            format!("{error:#}").contains("ambiguous header"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn header_prefix_refuses_invalid_recipe_bytes() -> Result<()> {
        let select = |prefix: &str| {
            serde_json::from_value::<Location>(json!({"header":"rb-signature","prefix":prefix}))
        };
        for valid in [" ", "~", &"x".repeat(64)] {
            select(valid)?;
        }
        let too_long = "x".repeat(65);
        let invalid = ["", "a\rb", "a\nb", "\t", "\u{7f}", "é", &too_long];
        let accepted: Vec<_> = invalid.into_iter().filter(|s| select(s).is_ok()).collect();
        ensure!(
            accepted.is_empty(),
            "accepted invalid prefixes {accepted:?}"
        );
        Ok(())
    }

    #[test]
    fn header_prefix_requires_an_exact_match_before_reading_the_remainder() -> Result<()> {
        let at: Location =
            serde_json::from_value(json!({"header":"rb-signature","prefix":"hmac-sha256="}))?;
        for value in ["synthetic-remainder", "HMAC-sha256=synthetic-remainder"] {
            let mut msg = json!({"headers":{"rb-signature":[value]}});
            let error = at
                .read(&mut msg)
                .err()
                .context("accepted a mismatched prefix")?;
            let diagnostic = format!("{error:#}");
            ensure!(diagnostic.contains("rb-signature") && diagnostic.contains("prefix"));
            ensure!(!diagnostic.contains("synthetic-remainder"));
        }
        Ok(())
    }
}
