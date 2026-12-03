//! Refund-shape evidence from the actuals of a passing replay pair.
use super::{Case, Report, partials, record, sequences};
use anyhow::{Result, ensure};
use std::collections::BTreeMap;

fn partial(c: &Case) -> bool {
    c.sample["input"]["money"] != c.order()["money"]
}

fn guest_refusal(c: &Case) -> Option<&str> {
    match (c.actual["category"].as_str()?, c.actual["code"].as_str()?) {
        ("rejected", reason) => Some(reason),
        ("not_sent" | "unknown", "plugin_error" | "upstream_unknown") => {
            // An indeterminate dispatch can also carry a parse or protocol error.
            c.actual["diagnostic"].as_str().filter(|reason| {
                matches!(*reason, "full_refund_required" | "refund_already_exists")
            })
        }
        _ => None,
    }
}

fn same_order(a: &Case, b: &Case) -> bool {
    a.order()["order_id"] == b.order()["order_id"]
        && a.sample["config"] == b.sample["config"]
        && a.sample["credentials"] == b.sample["credentials"]
}

fn prior_refund(first: &Case, second: &Case, sequences: &[Vec<String>]) -> bool {
    if !same_order(first, second)
        || first.sample["input"]["refund_id"] == second.sample["input"]["refund_id"]
        || !matches!(
            first.actual["result"]["refund"]["status"].as_str(),
            Some("succeeded" | "pending")
        )
    {
        return false;
    }
    for steps in sequences {
        if let (Some(a), Some(b)) = (
            steps.iter().position(|s| s == first.name()),
            steps.iter().position(|s| s == second.name()),
        ) {
            return a < b;
        }
    }
    let time = |c: &Case| c.sample["time"].as_str().and_then(plugin_host::time::parse);
    time(first).zip(time(second)).is_some_and(|(a, b)| {
        a < b || (a == b && guest_refusal(second) == Some("refund_already_exists"))
    })
}

fn within_limit(completions: &[&Case], limit: u64) -> Result<()> {
    let mut orders = BTreeMap::new();
    for &c in completions {
        let subject = (
            c.sample["config"].to_string(),
            c.sample["credentials"].to_string(),
            c.order()["order_id"].as_str().unwrap(),
        );
        let refunds = orders.entry(subject).or_insert_with(BTreeMap::new);
        refunds
            .entry(c.sample["input"]["refund_id"].as_str().unwrap())
            .or_insert(c.name());
        ensure!(
            refunds.len() as u64 <= limit,
            "per_order {limit} contradicted by distinct completed refunds on the same order: {}",
            refunds.values().copied().collect::<Vec<_>>().join(", ")
        );
    }
    Ok(())
}

pub(super) fn check(report: &mut Report, cases: &[Case]) -> Result<()> {
    let shape = report.refunds;
    let limit = shape.and_then(|s| s.per_order).map(|n| n.get());
    let completions = cases
        .iter()
        .filter(|c| {
            matches!(c.operation(), "create_refund" | "query_refund")
                && c.actual["category"] == "completed"
        })
        .collect::<Vec<_>>();
    if let Some(limit) = limit.filter(|n| *n > 1) {
        record(
            report,
            "create_refund",
            "refund_limit",
            "missing completed refund",
            within_limit(&completions, limit).map(|()| {
                (!completions.is_empty())
                    .then(|| format!("completed refund counts are within per_order {limit}"))
            }),
        )?;
    }
    if shape.is_none_or(|s| s.partial) && limit != Some(1) {
        return record(
            report,
            "query_refund",
            "partial_refunds",
            "need linked completed partial refunds with individual amount, cumulative total and refund number",
            partials(cases),
        );
    }

    let sequences = sequences(report.recipe.as_ref());
    let authentication = cases
        .iter()
        .find(|c| c.name() == "create_refund/signature_error")
        .and_then(guest_refusal);
    let mut partial_witness = None;
    let mut second_witness = None;
    for c in cases.iter().filter(|c| c.operation() == "create_refund") {
        let Some(reason) = guest_refusal(c) else {
            continue;
        };
        if Some(reason) == authentication {
            continue;
        }
        let first = completions
            .iter()
            .find(|first| prior_refund(first, c, &sequences));
        // A single refused request cannot stand in for two independent controls.
        if partial(c)
            && reason != "refund_already_exists"
            && (first.is_none() || reason == "full_refund_required")
        {
            partial_witness = Some(format!(
                "{} refused a different amount ({reason})",
                c.name()
            ));
        } else if let Some(first) = first
            && reason != "full_refund_required"
        {
            second_witness = Some(format!(
                "{} refused a distinct refund after {} ({reason})",
                c.name(),
                first.name()
            ));
        }
    }
    let partial_result = (|| {
        if shape.is_some_and(|s| !s.partial)
            && let Some(c) = completions.iter().find(|c| partial(c))
        {
            anyhow::bail!(
                "{} completed a refund with an amount different from the order",
                c.name()
            );
        }
        Ok(partial_witness)
    })();
    record(
        report,
        "create_refund",
        "partial_refusal",
        "missing guest refusal of a refund with a different amount",
        partial_result,
    )?;
    let second_result = if limit == Some(1) {
        within_limit(&completions, 1)
    } else {
        Ok(())
    };
    record(
        report,
        "create_refund",
        "second_refusal",
        "missing guest refusal of a second refund on the same order",
        second_result.map(|()| second_witness),
    )
}
