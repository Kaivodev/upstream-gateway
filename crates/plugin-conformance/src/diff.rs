//! JSON Pointer changes. Indices refer to the old document for removals and the
//! new document for additions/replacements. Set members align by identity.
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize)]
pub struct Change {
    pub op: &'static str,
    pub path: String,
    pub before: Value,
    pub after: Value,
}
pub fn escape(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}
fn identity(key: &str, v: &Value) -> Option<String> {
    let id = match key {
        "transform" => return None,
        "secret_placements" => json!([v["in"], v["name"], v["pointer"], v["credential"]]),
        "endpoints" | "capabilities" => v["name"].clone(),
        "credential_authority" => v["credential"].clone(),
        "routes" => json!([
            v["endpoint"],
            v["method"],
            v["path"],
            v["action"],
            v["credential"],
            v["use"]
        ]),
        _ if v.is_string() => v.clone(),
        _ => return None,
    };
    Some(id.to_string())
}
fn walk(path: &str, a: Option<&Value>, b: Option<&Value>, out: &mut Vec<Change>) {
    if a == b {
        return;
    }
    match (a, b) {
        (Some(Value::Object(x)), Some(Value::Object(y))) => {
            for key in x.keys().chain(y.keys()).collect::<BTreeSet<_>>() {
                walk(
                    &format!("{path}/{}", escape(key)),
                    x.get(key),
                    y.get(key),
                    out,
                )
            }
        }
        (Some(Value::Array(x)), Some(Value::Array(y))) => {
            let key = path.rsplit('/').next().unwrap();
            let index = |values: &[Value]| -> Option<BTreeMap<String, usize>> {
                let m: BTreeMap<_, _> = values
                    .iter()
                    .enumerate()
                    .map(|(i, v)| Some((identity(key, v)?, i)))
                    .collect::<Option<_>>()?;
                (m.len() == values.len()).then_some(m)
            };
            if let (Some(old), Some(new)) = (index(x), index(y)) {
                for id in old.keys().chain(new.keys()).collect::<BTreeSet<_>>() {
                    let (i, j) = (old.get(id), new.get(id));
                    walk(
                        &format!("{path}/{}", j.or(i).unwrap()),
                        i.map(|&n| &x[n]),
                        j.map(|&n| &y[n]),
                        out,
                    )
                }
            } else {
                for i in 0..x.len().max(y.len()) {
                    walk(&format!("{path}/{i}"), x.get(i), y.get(i), out)
                }
            }
        }
        _ => out.push(Change {
            op: if a.is_none() {
                "add"
            } else if b.is_none() {
                "remove"
            } else {
                "replace"
            },
            path: path.into(),
            before: a.cloned().unwrap_or_default(),
            after: b.cloned().unwrap_or_default(),
        }),
    }
}
pub fn changes(a: &Value, b: &Value) -> Vec<Change> {
    let mut rows = vec![];
    walk("", Some(a), Some(b), &mut rows);
    rows.sort_by(|x, y| (&x.path, x.op).cmp(&(&y.path, y.op)));
    rows
}
