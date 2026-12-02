use super::*;

fn string(e: &mut Encoder, tag: u32, value: Option<&str>) -> Result<(), Status> {
    if value == Some("") {
        return Err(invalid());
    }
    e.tagged(tag, value, Encoder::string);
    Ok(())
}

fn check_attributes(list: &[Attribute]) -> Result<(), Status> {
    if list.iter().any(|a| a.name.is_empty() || a.value.is_empty()) {
        return Err(invalid());
    }
    Ok(())
}

fn attributes(e: &mut Encoder, tag: u32, list: &[Attribute]) -> Result<(), Status> {
    check_attributes(list)?;
    e.tagged(tag, (!list.is_empty()).then_some(list), Encoder::attributes);
    Ok(())
}

fn facts(e: &mut Encoder, tag: u32, value: Option<&OrderFacts>) -> Result<(), Status> {
    if let Some(f) = value {
        if f.created_at.is_none() {
            return Err(invalid());
        }
        check_attributes(&f.references)?;
        check_attributes(&f.facts)?;
    }
    e.tagged(tag, value, Encoder::order_facts);
    Ok(())
}

fn refund_fields(e: &mut Encoder, v: &RefundInput, query: bool) -> Result<bool, Status> {
    let refund_only = v.reason.is_some() || v.callback_url.is_some() || !v.attributes.is_empty();
    if (query && refund_only) || (!query && v.upstream_refund_id.is_some()) {
        return Err(invalid());
    }
    facts(e, 4, v.order_facts.as_ref())?;
    if let Some(total) = &v.total {
        if !positive_money(total)
            || v.money
                .as_ref()
                .is_none_or(|m| m.currency != total.currency)
        {
            return Err(invalid());
        }
        e.u32(5);
        e.money(total);
    }
    string(e, 6, v.reason.as_deref())?;
    string(e, 7, v.callback_url.as_deref())?;
    attributes(e, 8, &v.attributes)?;
    string(e, 9, v.upstream_refund_id.as_deref())?;
    Ok(refund_only || v.upstream_refund_id.is_some() || (v.total.is_some() && v.total != v.money))
}

impl Input {
    // Append to the complete legacy digest material. Return whether execution requires v4.
    pub(super) fn append_extensions(&self, e: &mut Encoder) -> Result<bool, Status> {
        match self {
            Self::Create(v) => {
                if v.order_facts
                    .as_ref()
                    .is_some_and(|f| f.upstream_id.is_some() || !f.references.is_empty())
                {
                    return Err(invalid());
                }
                string(e, 9, v.intent.as_deref())?;
                attributes(e, 10, &v.attributes)?;
                facts(e, 11, v.order_facts.as_ref())?;
                Ok(v.intent.as_deref().is_some_and(|s| s != "sale") || !v.attributes.is_empty())
            }
            Self::Query(v) | Self::Close(v) => {
                facts(e, 3, v.order_facts.as_ref())?;
                Ok(false)
            }
            Self::Refund(v) => refund_fields(e, v, false),
            Self::QueryRefund(v) => refund_fields(e, v, true),
            Self::Route(v) => {
                e.tagged(6, v.path_suffix.as_deref(), Encoder::string);
                Ok(false)
            }
            Self::Verify(v) => {
                facts(e, 4, v.order_facts.as_ref())?;
                string(e, 5, v.wire_id.as_deref())?;
                let raw = required(v.raw.as_ref())?;
                e.tagged(106, raw.path_suffix.as_deref(), Encoder::string);
                Ok(v.wire_id.is_some())
            }
        }
    }
}
