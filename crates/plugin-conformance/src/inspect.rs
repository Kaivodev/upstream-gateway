use crate::{
    coverage,
    declarations::{self, Declarations},
    diff,
    material::Material,
};
use anyhow::{Context, Result, ensure};
use plugin_host::{
    abi::v4::Limits,
    package::{digest, hex},
};
use plugin_package::{
    Endpoint, Manifest, Registry, base_url_host, fixtures_sha256, package_sha256,
};
use serde_json::{Value, json};
use std::{fmt::Write, path::Path};

fn derived(m: &Manifest, d: Option<&Declarations>) -> Value {
    let endpoints = m
        .endpoints
        .iter()
        .map(|(name, e)| match e {
            Endpoint::Fixed { fixed } => {
                json!({"name":name,"fixed":fixed,"config":null,"hosts":[base_url_host(fixed,true)]})
            }
            Endpoint::Config { config, hosts } => {
                json!({"name":name,"fixed":null,"config":config,"hosts":hosts})
            }
        })
        .collect::<Vec<_>>();
    let names = m
        .operations
        .iter()
        .map(|op| (format!("op.{op}@1"), "operation"))
        .chain(m.requires.iter().cloned().map(|s| (s, "requires")));
    let capabilities=names.map(|(name,source)|{
        let c=&Registry::host().capabilities()[&name];
        json!({"name":name,"source":source,"tier":coverage::tier(c.tier),"risk":format!("{:?}",c.risk)})
    }).collect::<Vec<_>>();
    let (_, fuel, wall) = Limits::CLASSES
        .iter()
        .find(|(name, ..)| *name == m.resource_class)
        .expect("admitted resource class");
    let routes = d.map(|d| d.routes.as_slice()).unwrap_or_default();
    let authority = d
        .map(|d| d.credential_authority.as_slice())
        .unwrap_or_default();
    let exceptions = authority
        .iter()
        .filter_map(|a| a.exception.as_deref())
        .collect::<Vec<_>>();
    let status = if m.r#type != "verification" {
        "not_applicable"
    } else if !exceptions.is_empty() {
        "exception"
    } else if routes.is_empty() && authority.is_empty() {
        "unassessed"
    } else {
        "declared"
    };
    json!({"endpoints":endpoints,"capabilities":capabilities,"resource":{"class":m.resource_class,
        "fuel_per_step":fuel,"step_wall_ms":wall.as_millis() as u64,"memory_bytes":Limits::MEMORY_BYTES,
        "response_bytes":m.max_response_bytes.unwrap_or(Limits::BODY_BYTES as u32)},
        "refunds":d.and_then(|d| d.refunds),
        "events":d.and_then(|d| d.events.as_ref()),
        "message_facts":{"query":d.and_then(|d| d.query.clone()),"callback":d.and_then(|d| d.callback.clone())},
        "verification_access":{"status":status,"routes":routes,"credential_authority":authority,"exceptions":exceptions}})
}

fn projection(dir: &Path, declaration: Option<&Path>) -> Result<Value> {
    let p = Material::read(dir)?;
    let host = p.structure()?;
    let fixtures = p.fixtures()?;
    if let Some(f) = &fixtures {
        p.replay(host, f)?;
    }
    let m = p.admitted.manifest();
    let sidecar = declarations::read(&p.dir, declaration, m)?;
    Ok(
        json!({"package":{"code":m.code,"type":m.r#type,"version":m.version,
        "component_bytes":p.wasm.len(),"component_sha256":digest(&p.wasm),
        "package_sha256":hex(&package_sha256(p.admitted.original_bytes(),&p.wasm)),
        "fixture_count":fixtures.as_ref().map_or(0,|f|f.len()),
        "fixtures_sha256":fixtures.as_ref().map(|f|hex(&fixtures_sha256(f)))},
        "manifest":p.value()?,"derived":derived(m,sidecar.as_ref().map(|(d,_)|d)),
        "declarations_sha256":sidecar.map(|(_,hash)|hash)}),
    )
}
pub fn run(
    dir: &Path,
    previous: Option<&Path>,
    declaration: Option<&Path>,
    previous_declaration: Option<&Path>,
) -> Result<Value> {
    let mut current = projection(dir, declaration)?;
    let (previous, changes) = if let Some(p) = previous {
        let old = projection(p, previous_declaration)?;
        let pkg = &old["package"];
        ensure!(
            pkg["code"] == current["package"]["code"] && pkg["type"] == current["package"]["type"],
            "previous package is a different role"
        );
        (
            json!({"version":pkg["version"],"package_sha256":pkg["package_sha256"]}),
            diff::changes(&old, &current),
        )
    } else {
        (Value::Null, vec![])
    };
    current["schema"] = "kaivo.plugin.inspect.v1".into();
    current["previous"] = previous;
    current["changes"] = serde_json::to_value(changes)?;
    Ok(current)
}
pub fn human(v: &Value) -> Result<String> {
    let mut s = String::new();
    for (heading, paths) in [
        (
            "Package and provenance",
            &[
                "/package",
                "/manifest/build",
                "/declarations_sha256",
                "/manifest/abi_version",
                "/manifest/abi_rc",
                "/manifest/critical",
            ][..],
        ),
        (
            "Endpoints and allowed hosts",
            &["/derived/endpoints", "/manifest/config"],
        ),
        (
            "Credentials, placements and authority",
            &[
                "/manifest/credentials",
                "/manifest/secret_placements",
                "/derived/verification_access",
            ],
        ),
        (
            "Callback ingress and acknowledgements",
            &["/manifest/callback", "/manifest/identifiers"],
        ),
        ("Attributes and buyer privacy", &["/manifest/attributes"]),
        ("Refunds", &["/derived/refunds"]),
        ("Events per order", &["/derived/events"]),
        (
            "Declared upstream message facts: payee on the wire and statuses (cross-checked against fixtures)",
            &["/derived/message_facts"],
        ),
        (
            "Operations and capabilities",
            &[
                "/derived/capabilities",
                "/manifest/payment_methods",
                "/manifest/currencies",
                "/manifest/instructions",
                "/manifest/offline_operations",
                "/manifest/lazy_create",
                "/manifest/settle_delay_seconds",
                "/manifest/min_query_interval_seconds",
            ],
        ),
        (
            "Resources and state",
            &["/derived/resource", "/manifest/state"],
        ),
    ] {
        writeln!(s, "{heading}")?;
        for path in paths {
            let label = path.rsplit('/').next().unwrap();
            let value = v.pointer(path).unwrap_or(&Value::Null);
            match value {
                Value::Object(map) if !map.is_empty() => {
                    for (k, item) in map {
                        writeln!(s, "  {label}.{k}  {item}")?
                    }
                }
                Value::Array(rows) if !rows.is_empty() => {
                    for row in rows {
                        writeln!(s, "  {label}  {row}")?
                    }
                }
                _ => writeln!(s, "  {label}  {value}")?,
            }
        }
        s.push('\n');
    }
    writeln!(s, "Changes")?;
    if v["previous"].is_null() {
        writeln!(s, "  No previous version supplied")?
    } else {
        writeln!(s, "  Previous {}", v["previous"])?;
        for c in v["changes"].as_array().context("changes")? {
            let mark = match c["op"].as_str() {
                Some("add") => "+",
                Some("remove") => "-",
                _ => "~",
            };
            writeln!(
                s,
                "{mark} {}  {} -> {}",
                c["path"].as_str().unwrap(),
                c["before"],
                c["after"]
            )?;
        }
    }
    Ok(s)
}
