//! The sample projection of the WIT records. The same field list reads and writes each record.
use super::super::{callbacks, ops::*, step::Input, types::*};
use anyhow::{Context, Result, bail, ensure};
use base64::prelude::*;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

pub(super) trait Codec: Sized {
    fn read(v: &Value) -> Result<Self>;
    fn write(&self) -> Value;
}

macro_rules! scalar {
    ($($t:ty),+) => {$(
        impl Codec for $t {
            fn read(v: &Value) -> Result<Self> { Ok(serde_json::from_value(v.clone())?) }
            fn write(&self) -> Value { json!(self) }
        }
    )+};
}
scalar!(String, bool, u16);

impl<T: Codec> Codec for Option<T> {
    fn read(v: &Value) -> Result<Self> {
        // The strict reader rejects explicit null before projecting any record.
        (!v.is_null()).then(|| T::read(v)).transpose()
    }
    fn write(&self) -> Value {
        self.as_ref().map_or(Value::Null, T::write)
    }
}
impl<T: Codec> Codec for Vec<T> {
    fn read(v: &Value) -> Result<Self> {
        v.as_array()
            .context("expected list")?
            .iter()
            .map(T::read)
            .collect()
    }
    fn write(&self) -> Value {
        Value::Array(self.iter().map(T::write).collect())
    }
}
impl Codec for Vec<u8> {
    fn read(v: &Value) -> Result<Self> {
        Ok(BASE64_STANDARD.decode(v.as_str().context("expected base64")?)?)
    }
    fn write(&self) -> Value {
        BASE64_STANDARD.encode(self).into()
    }
}
impl Codec for UtcTime {
    fn read(v: &Value) -> Result<Self> {
        let (seconds, nanos) = v
            .as_str()
            .filter(|s| s.ends_with('Z'))
            .and_then(crate::time::parse)
            .context("invalid UTC time")?;
        Ok(Self { seconds, nanos })
    }
    fn write(&self) -> Value {
        crate::time::format((self.seconds, self.nanos))
            .expect("validated time")
            .into()
    }
}
impl Codec for Headers {
    fn read(v: &Value) -> Result<Self> {
        let mut names = BTreeSet::new();
        v.as_object()
            .context("expected headers")?
            .iter()
            .map(|(k, v)| {
                ensure!(
                    names.insert(k.to_ascii_lowercase()),
                    "duplicate header name"
                );
                Ok((k.clone(), Vec::<String>::read(v)?))
            })
            .collect()
    }
    fn write(&self) -> Value {
        Value::Object(self.iter().map(|(k, vs)| (k.clone(), vs.write())).collect())
    }
}

macro_rules! record {
    ($t:ty { $($field:ident),* $(; $($skip:ident),+)? }) => {
        impl Codec for $t {
            fn read(v: &Value) -> Result<Self> {
                let map = v.as_object().context("expected record")?;
                let fields = [$(stringify!($field).trim_end_matches('_')),*];
                ensure!(map.keys().all(|k| fields.contains(&k.as_str())), "unknown record member");
                Ok(Self {
                    $($field: Codec::read(&v[stringify!($field).trim_end_matches('_')]).with_context(|| stringify!($field))?,)*
                    $($($skip: Default::default(),)+)?
                })
            }
            fn write(&self) -> Value {
                let mut o = Map::new();
                $(let v = self.$field.write();
                  if !v.is_null() { o.insert(stringify!($field).trim_end_matches('_').into(),v); })*
                Value::Object(o)
            }
        }
    }
}
record!(Money { amount, currency });
record!(Attribute { name, value });
record!(Order {order_id,money,created_at,pay_before,upstream_id,references,facts,state; wire_id});
record!(Movement {
    id,
    kind,
    money,
    final_,
    occurred_at
});
record!(Instruction {
    kind,
    value,
    fields
});
record!(Payment {
    order_id,
    upstream_id,
    references,
    money,
    status,
    binding,
    movements,
    instruction,
    paid_at,
    expires_at,
    facts
});
record!(Refund {
    order_id,
    refund_id,
    upstream_refund_id,
    total,
    money,
    status,
    binding,
    succeeded_at,
    facts
});
record!(create_payment::Input {
    order,
    method,
    intent,
    callback_url,
    attributes
});
record!(create_refund::Input {order,refund_id,total,money,reason,callback_url,attributes; wire_refund_id});
record!(query_refund::Input {order,refund_id,upstream_refund_id,total,money; wire_refund_id});
record!(callback::Inbound {
    method,
    path_suffix,
    raw_query,
    headers,
    body,
    source_ip
});
record!(callback::Input {
    subject,
    order,
    refund,
    raw
});
// The owner passes the routed wire ids on unchanged, so a sample records them as given.
record!(callback::Subject {
    kind,
    wire_id,
    wire_refund_id,
    reference
});
record!(callback::RefundBinding {refund_id,upstream_refund_id,total,money; wire_refund_id});
record!(callback::Event {
    event_id,
    occurred_at,
    body
});
record!(callbacks::Subject {
    kind,
    order_id,
    refund_id,
    reference,
    wire_id,
    wire_refund_id
});
record!(plugin_package::Ack {
    status,
    body,
    content_type
});
record!(crate::types::HttpRequest {
    method,
    url,
    headers,
    body
});
record!(Response {status,headers,body; transport});

impl Codec for callback::EventBody {
    fn read(v: &Value) -> Result<Self> {
        ensure!(v.as_object().is_some_and(|o| o.len() == 1), "invalid event");
        if let Some(p) = v.get("payment") {
            Ok(Self::Payment(Payment::read(p)?))
        } else if let Some(r) = v.get("refund") {
            Ok(Self::Refund(Refund::read(r)?))
        } else {
            bail!("unsupported event body")
        }
    }
    fn write(&self) -> Value {
        match self {
            Self::Payment(p) => json!({"payment":p.write()}),
            Self::Refund(r) => json!({"refund":r.write()}),
            Self::Other(_) => unreachable!("unvalidated event"),
        }
    }
}

pub(super) fn input(op: &str, v: &Value) -> Result<Input> {
    Ok(match op {
        "create_payment" => Input::CreatePayment(Codec::read(v)?),
        "query_payment" => Input::QueryPayment(Codec::read(v)?),
        "close_payment" => Input::ClosePayment(Codec::read(v)?),
        "create_refund" => Input::CreateRefund(Codec::read(v)?),
        "query_refund" => Input::QueryRefund(Codec::read(v)?),
        "route_callback" => Input::Route(Codec::read(v)?),
        "verify_callback" => Input::Verify(Codec::read(v)?),
        _ => bail!("unknown operation"),
    })
}

pub(super) struct PaymentOutput {
    pub payment: Payment,
    pub code: Option<String>,
    pub state: Option<Vec<u8>>,
}
pub(super) struct RefundOutput {
    pub refund: Refund,
    pub code: Option<String>,
    pub state: Option<Vec<u8>>,
}
pub(super) struct Route {
    pub subjects: Vec<callbacks::Subject>,
    pub ack: Option<plugin_package::Ack>,
}
pub(super) struct Verify {
    pub events: Vec<callback::Event>,
    pub ack: plugin_package::Ack,
}
record!(PaymentOutput {
    payment,
    code,
    state
});
record!(RefundOutput {
    refund,
    code,
    state
});
record!(Route { subjects, ack });
record!(Verify { events, ack });

pub(super) fn result(op: &str, v: &Value) -> Result<Value> {
    Ok(match op {
        "route_callback" => Route::read(v)?.write(),
        "verify_callback" => Verify::read(v)?.write(),
        "create_refund" | "query_refund" => RefundOutput::read(v)?.write(),
        _ => PaymentOutput::read(v)?.write(),
    })
}
