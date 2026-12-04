use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::fmt;
use std::fmt::Write;
struct Node<const FRACTIONS: bool>(usize);
impl<'de, const FRACTIONS: bool> DeserializeSeed<'de> for Node<FRACTIONS> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}
impl<'de, const FRACTIONS: bool> Visitor<'de> for Node<FRACTIONS> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON, at most 64 containers deep")
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        if FRACTIONS && v.is_finite() {
            Ok(v.into())
        } else {
            Err(E::custom("expected an integer"))
        }
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        if self.0 >= 64 {
            return Err(de::Error::custom("depth limit"));
        }
        let mut arr = Vec::new();
        while let Some(v) = a.next_element_seed(Node::<FRACTIONS>(self.0 + 1))? {
            arr.push(v)
        }
        Ok(Value::Array(arr))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        if self.0 >= 64 {
            return Err(de::Error::custom("depth limit"));
        }
        let mut map = serde_json::Map::new();
        while let Some(k) = a.next_key::<String>()? {
            if map.contains_key(&k) {
                return Err(de::Error::custom("duplicate field"));
            }
            map.insert(k, a.next_value_seed(Node::<FRACTIONS>(self.0 + 1))?);
        }
        Ok(Value::Object(map))
    }
}
pub fn object(b: &[u8]) -> anyhow::Result<Value> {
    strict_object::<false>(b)
}
pub(crate) fn strict_object<const FRACTIONS: bool>(b: &[u8]) -> anyhow::Result<Value> {
    anyhow::ensure!(b.len() <= 1 << 20, "JSON size limit");
    let mut d = serde_json::Deserializer::from_slice(b);
    let v = Node::<FRACTIONS>(0)
        .deserialize(&mut d)
        .map_err(|_| anyhow::anyhow!("invalid strict JSON"))?;
    d.end().map_err(|_| anyhow::anyhow!("trailing JSON data"))?;
    anyhow::ensure!(v.is_object(), "expected a JSON object");
    Ok(v)
}
fn quote(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c)
            }
            '\0'..='\x1f' => write!(out, "\\u{:04x}", c as u32).unwrap(),
            _ => out.push(c),
        }
    }
    out.push('"');
}
fn write_value(v: &Value, out: &mut String) {
    match v {
        Value::String(s) => quote(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',')
                }
                write_value(x, out)
            }
            out.push(']')
        }
        Value::Object(o) => {
            out.push('{');
            let mut keys: Vec<_> = o.keys().collect();
            keys.sort_unstable();
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',')
                }
                quote(k, out);
                out.push(':');
                write_value(&o[k], out)
            }
            out.push('}')
        }
        _ => out.push_str(&v.to_string()),
    }
}
pub fn canonical(v: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_value(v, &mut out);
    out.into_bytes()
}
