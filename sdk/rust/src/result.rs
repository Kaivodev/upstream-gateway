//! Typed constructors for public protocol results. The owner decides settlement.
use crate::types::*;
pub const NOT_FOUND: &str = "not_found";
pub const TIMEOUT_INFERRED_CLOSE: &str = "timeout_inferred_close";
pub const STANDARD_CODES: &[&str] = &[NOT_FOUND, TIMEOUT_INFERRED_CLOSE];
pub fn extra(code: Option<String>, state: Option<Vec<u8>>) -> Option<Extra> {
    state
        .as_ref()
        .is_none_or(|s| s.len() <= 4096)
        .then_some(Extra { code, state })
}
pub fn attribute(name: &str, value: &str) -> Attribute {
    Attribute {
        name: name.into(),
        value: value.into(),
    }
}
pub fn reference(name: &str, value: &str) -> Attribute {
    attribute(name, value)
}
pub enum Privacy {
    Public,
    Buyer,
}
pub enum AttributeType {
    Ip,
    Enum,
    Token,
    Digits,
    HttpsUrl,
    Text,
}
pub struct AttributeDeclaration<'a> {
    pub name: &'a str,
    pub kind: AttributeType,
    pub required: bool,
    pub privacy: Privacy,
}
impl AttributeDeclaration<'_> {
    pub fn get<'a>(&self, attributes: &'a [Attribute]) -> Option<&'a str> {
        attributes
            .iter()
            .find(|a| a.name == self.name)
            .map(|a| a.value.as_str())
    }
}
pub enum AttributeValue<'a> {
    Ip(std::net::IpAddr),
    Enum(&'a str),
    Token(&'a str),
    Digits(&'a str),
    HttpsUrl(&'a str),
    Text(&'a str),
}
impl AttributeDeclaration<'_> {
    /// The host validates values against the manifest before it calls the guest.
    pub fn read<'a>(
        &self,
        attributes: &'a [Attribute],
    ) -> Result<Option<AttributeValue<'a>>, &'static str> {
        let Some(s) = self.get(attributes) else {
            return if self.required {
                Err("attribute_unavailable")
            } else {
                Ok(None)
            };
        };
        Ok(Some(match self.kind {
            AttributeType::Ip => AttributeValue::Ip(s.parse().map_err(|_| "attribute_invalid")?),
            AttributeType::Enum => AttributeValue::Enum(s),
            AttributeType::Token => AttributeValue::Token(s),
            AttributeType::Digits => AttributeValue::Digits(s),
            AttributeType::HttpsUrl => AttributeValue::HttpsUrl(s),
            AttributeType::Text => AttributeValue::Text(s),
        }))
    }
}
names!(PaymentStatus { Pending=>"pending", Paid=>"paid", Closed=>"closed", Reversed=>"reversed", Failed=>"failed", Unknown=>"unknown" });
names!(RefundStatus { Pending=>"pending", Succeeded=>"succeeded", Failed=>"failed", Unknown=>"unknown" });
names!(MovementKind { Charge=>"charge", Refund=>"refund", Fee=>"fee", Reversal=>"reversal" });
names!(PaymentBinding { OrderId=>"order-id", Reference=>"reference", None=>"none" });
names!(RefundBinding { RefundId=>"refund-id", Reference=>"reference", None=>"none" });
pub fn payment(order: &Order, status: PaymentStatus, binding: PaymentBinding) -> Payment {
    Payment {
        order_id: order.order_id.clone(),
        upstream_id: order.upstream_id.clone(),
        references: vec![],
        money: order.money.clone(),
        status: status.as_str().into(),
        binding: binding.as_str().into(),
        movements: vec![],
        instruction: None,
        paid_at: None,
        expires_at: None,
        facts: vec![],
    }
}
pub fn refund(
    order_id: &str,
    refund_id: &str,
    total: Money,
    money: Money,
    status: RefundStatus,
    binding: RefundBinding,
) -> Refund {
    Refund {
        order_id: order_id.into(),
        refund_id: refund_id.into(),
        upstream_refund_id: None,
        total,
        money,
        status: status.as_str().into(),
        binding: binding.as_str().into(),
        succeeded_at: None,
        facts: vec![],
    }
}
pub fn movement(kind: MovementKind, money: Money, final_: bool) -> Movement {
    Movement {
        id: None,
        kind: kind.as_str().into(),
        money,
        final_,
        occurred_at: None,
    }
}
pub fn redirect(url: &str) -> Instruction {
    Instruction {
        kind: "redirect".into(),
        value: url.into(),
        fields: vec![],
    }
}
pub fn qr(value: &str) -> Instruction {
    Instruction {
        kind: "qr".into(),
        value: value.into(),
        fields: vec![],
    }
}
pub fn form_post(url: &str, fields: Vec<Attribute>) -> Instruction {
    Instruction {
        kind: "form_post".into(),
        value: url.into(),
        fields,
    }
}
pub use crate::types::Failure::{Failed, Rejected, Unknown};
#[cfg(feature = "callback")]
pub mod callback {
    use crate::callback::{Ack, Event, Routing, Subject, Verified};
    pub fn ack(name: &str) -> Ack {
        Ack {
            name: name.into(),
            fields: vec![],
        }
    }
    pub fn route(subjects: Vec<Subject>, ack: Option<Ack>) -> Routing {
        Routing { subjects, ack }
    }
    pub fn verified(events: Vec<Event>, ack: Ack) -> Verified {
        Verified { events, ack }
    }
}
