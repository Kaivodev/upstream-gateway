//! WIT payload size, shared by input and output. Byte lists count their raw
//! length. Other lists charge 16 per element, and records and options charge 16.
//! Tuples, variants and results count their contents. Counting may stop once
//! the step exceeds its limit.
use super::{
    ops::*,
    scan::Scanner,
    step::{Input, Step},
    types::*,
};

pub(super) const STEP_BYTES: usize = 1 << 20;

pub(super) trait Measure {
    fn measure(&self) -> usize;
    fn leaks(&self, scan: &Scanner) -> bool;
}

impl Measure for String {
    fn leaks(&self, scan: &Scanner) -> bool {
        scan.bytes(self.as_bytes())
    }
    fn measure(&self) -> usize {
        self.len()
    }
}
impl Measure for Vec<u8> {
    fn leaks(&self, scan: &Scanner) -> bool {
        scan.bytes(self)
    }
    fn measure(&self) -> usize {
        self.len()
    }
}
impl<T: Measure> Measure for [T] {
    fn leaks(&self, scan: &Scanner) -> bool {
        self.iter().any(|v| v.leaks(scan))
    }
    fn measure(&self) -> usize {
        let mut bytes = self.len().saturating_mul(16);
        for item in self {
            if bytes > STEP_BYTES {
                break;
            }
            bytes = bytes.saturating_add(item.measure());
        }
        bytes
    }
}
impl<T: Measure> Measure for Option<T> {
    fn leaks(&self, scan: &Scanner) -> bool {
        self.as_ref().is_some_and(|v| v.leaks(scan))
    }
    fn measure(&self) -> usize {
        16 + self.as_ref().map_or(0, Measure::measure)
    }
}
impl<A: Measure, B: Measure> Measure for (A, B) {
    fn leaks(&self, scan: &Scanner) -> bool {
        self.0.leaks(scan) || self.1.leaks(scan)
    }
    fn measure(&self) -> usize {
        self.0.measure() + self.1.measure()
    }
}
impl<A: Measure, B: Measure> Measure for Result<A, B> {
    fn leaks(&self, scan: &Scanner) -> bool {
        match self {
            Ok(a) => a.leaks(scan),
            Err(b) => b.leaks(scan),
        }
    }
    fn measure(&self) -> usize {
        match self {
            Ok(a) => a.measure(),
            Err(b) => b.measure(),
        }
    }
}
impl<T: Measure> Measure for Vec<T> {
    fn leaks(&self, scan: &Scanner) -> bool {
        self.as_slice().leaks(scan)
    }
    fn measure(&self) -> usize {
        self.as_slice().measure()
    }
}

// No `Copy` value owns the text that a leak scan must see.
fn fixed<T: Copy>(_: &T) {}

macro_rules! record {
    ($ty:path { $($field:ident),* $(; $($scalar:ident),+)? }) => {
        impl Measure for $ty {
            fn leaks(&self, _scan: &Scanner) -> bool { false $(|| self.$field.leaks(_scan))* }
            fn measure(&self) -> usize {
                let Self { $($field,)* $($($scalar,)+)? } = self;
                $($(fixed($scalar);)+)?
                16 $(+ $field.measure())*
            }
        }
    };
}
record!(UtcTime { ; seconds, nanos });
record!(Money { amount, currency });
record!(Attribute { name, value });
record!(Request {
    transport,
    endpoint,
    method,
    target,
    headers,
    body
});
record!(Response { transport, headers, body; status });
record!(Order {
    order_id,
    wire_id,
    money,
    created_at,
    pay_before,
    upstream_id,
    references,
    facts,
    state
});
record!(Movement { id, kind, money, occurred_at; final_ });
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
record!(Extra { code, state });
record!(create_payment::Input {
    order,
    method,
    intent,
    callback_url,
    attributes
});
record!(create_refund::Input {
    order,
    refund_id,
    wire_refund_id,
    total,
    money,
    reason,
    callback_url,
    attributes
});
record!(query_refund::Input {
    order,
    refund_id,
    wire_refund_id,
    upstream_refund_id,
    total,
    money
});
record!(callback::Inbound {
    method,
    path_suffix,
    raw_query,
    headers,
    body,
    source_ip
});
record!(callback::Subject {
    kind,
    wire_id,
    wire_refund_id,
    reference
});
record!(callback::Ack { name, fields });
record!(callback::Routing { subjects, ack });
record!(callback::RefundBinding {
    refund_id,
    wire_refund_id,
    upstream_refund_id,
    total,
    money
});
record!(callback::Input {
    subject,
    order,
    refund,
    raw
});
record!(callback::OtherEvent {
    kind,
    order_id,
    fields
});
record!(callback::Event {
    event_id,
    occurred_at,
    body
});
record!(callback::Verified { events, ack });

macro_rules! variants {
    ($ty:path, $($case:ident),+) => {
        impl Measure for $ty {
            fn leaks(&self, scan: &Scanner) -> bool { match self { $(Self::$case(v) => v.leaks(scan)),+ } }
            fn measure(&self) -> usize {
                match self { $(Self::$case(v) => v.measure()),+ }
            }
        }
    };
}
variants!(Failure, Rejected, Unknown, Failed);
variants!(create_payment::Step, Request, Done, Fail);
variants!(query_payment::Step, Request, Done, Fail);
variants!(close_payment::Step, Request, Done, Fail);
variants!(create_refund::Step, Request, Done, Fail);
variants!(query_refund::Step, Request, Done, Fail);
variants!(callback::EventBody, Payment, Refund, Other);
variants!(
    Input,
    CreatePayment,
    QueryPayment,
    ClosePayment,
    CreateRefund,
    QueryRefund,
    Route,
    Verify
);
variants!(
    Step,
    CreatePayment,
    QueryPayment,
    ClosePayment,
    CreateRefund,
    QueryRefund,
    Route,
    Verify
);
