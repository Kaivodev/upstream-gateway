//! Only recipe-independent synthetic generators may produce buyer values.
use super::*;
use plugin_package::Manifest;

pub fn generate(name: &str) -> Result<Value> {
    Ok(match name {
        "text" | "token" => json!("test-buyer"),
        "digits" => json!("700001"),
        "ip" => json!("127.0.0.2"),
        "https_url" => json!("https://buyer.example.test/"),
        "email" => json!("buyer@example.test"),
        "integer" => json!(700001),
        "boolean" => json!(false),
        _ => bail!("unknown generator"),
    })
}

pub fn inputs(r: &mut recipe::Recipe, m: &Manifest) -> Result<()> {
    for (name, generator) in &r.buyer_inputs {
        ensure!(
            m.attributes
                .get(name)
                .is_some_and(|a| a.privacy.as_deref() == Some("buyer")
                    && (a.r#type == *generator || a.r#type == "text" && generator == "email"))
        );
    }
    for a in r.scenarios.iter_mut().flat_map(|s| &mut s.actions) {
        let Action::Run { run, input, .. } = a else {
            continue;
        };
        if !matches!(run.as_str(), "create_payment" | "create_refund") {
            continue;
        }
        let attrs = input
            .as_object_mut()
            .context("buyer input")?
            .entry("attributes")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .context("attributes")?;
        ensure!(attrs.iter().all(|a| a["name"].as_str().is_some_and(|n| {
            m.attributes
                .get(n)
                .is_some_and(|f| f.privacy.as_deref() != Some("buyer"))
        })));
        for (name, rule) in m
            .attributes
            .iter()
            .filter(|(_, r)| r.privacy.as_deref() == Some("buyer"))
        {
            let generator = match r.buyer_inputs.get(name) {
                Some(g) => g.as_str(),
                None if rule.required => rule.r#type.as_str(),
                None => continue,
            };
            let mut value = if generator == "enum" {
                rule.values
                    .as_ref()
                    .and_then(|v| v.first())
                    .context("enum")?
                    .clone()
            } else {
                generate(generator)?
                    .as_str()
                    .context("buyer attribute")?
                    .to_owned()
            };
            if let Some(max) = rule.max.map(usize::from) {
                if matches!(generator, "text" | "token" | "digits") {
                    value.truncate(max);
                }
                ensure!(value.len() <= max);
            }
            attrs.push(json!({"name":name,"value":value}));
        }
    }
    Ok(())
}
