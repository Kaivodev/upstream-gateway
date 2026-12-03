use crate::{
    Gateway, Next, Step, currency, done, failed, single, unknown,
    wire::{Fields, QUERY_REFUND, REFUND, amount_exceeds, biz, post, success},
};
use kaivo_upstream_sdk::{
    money,
    result::{self, RefundBinding, RefundStatus},
    types::*,
};

pub struct RefundInput<'a> {
    pub order: &'a Order,
    pub refund_id: &'a str,
    pub wire_refund_id: &'a str,
    pub total: &'a Money,
    pub money: &'a Money,
}

impl Gateway<'_> {
    pub fn create_refund(
        &self,
        input: RefundInput,
        reason: Option<&str>,
        responses: &[Response],
    ) -> Step<Refund> {
        self.refund_operation(REFUND, input, reason, responses)
    }

    pub fn query_refund(&self, input: RefundInput, responses: &[Response]) -> Step<Refund> {
        self.refund_operation(QUERY_REFUND, input, None, responses)
    }

    fn refund_operation(
        &self,
        method: &str,
        input: RefundInput,
        reason: Option<&str>,
        responses: &[Response],
    ) -> Step<Refund> {
        let response = single(responses)?;
        for m in [&input.order.money, input.total, input.money] {
            currency(m)?;
        }
        let create = method == REFUND;
        if let Some(r) = response {
            return self.response(method, r, input.order, Some(input.wire_refund_id), |node| {
                success(node, method)?;
                node.required("out_trade_no")?;
                node.trade_no(input.order)?;
                let (money, total, status) = if create {
                    let fee = node
                        .required_amount("refund_fee")
                        .map_err(|_| unknown("refund_amount_mismatch"))?;
                    if amount_exceeds(&input.money.amount, &fee)
                        || amount_exceeds(&fee, &input.order.money.amount)
                    {
                        return Err(unknown("refund_amount_mismatch"));
                    }
                    let status = match node.field("fund_change")? {
                        Some("Y") => RefundStatus::Succeeded,
                        Some("N") => RefundStatus::Pending,
                        _ => RefundStatus::Unknown,
                    };
                    (input.money.clone(), input.total.clone(), status)
                } else {
                    node.required("out_request_no")?;
                    let observed = |name| -> Result<Money, Failure> {
                        Ok(Money {
                            amount: node.required_amount(name)?,
                            currency: "CNY".into(),
                        })
                    };
                    let money = observed("refund_amount")?;
                    let total = observed("total_amount")?;
                    let status = match node.field("refund_status")? {
                        _ if money.amount == "0"
                            || amount_exceeds(&money.amount, &total.amount) =>
                        {
                            RefundStatus::Unknown
                        }
                        None | Some("REFUND_SUCCESS") => RefundStatus::Succeeded,
                        _ => RefundStatus::Unknown,
                    };
                    (money, total, status)
                };
                let mut refund = result::refund(
                    &input.order.order_id,
                    input.refund_id,
                    total,
                    money,
                    status,
                    RefundBinding::RefundId,
                );
                if matches!(status, RefundStatus::Succeeded) {
                    refund.succeeded_at = node.date("gmt_refund_pay")?;
                }
                Ok(done(refund))
            });
        }
        let mut fields = vec![("out_trade_no", input.order.wire_id.as_str())];
        let amount;
        if create {
            amount = money::format_decimal(&input.money.amount, 2)
                .ok_or_else(|| failed("input_amount"))?;
            fields.push(("refund_amount", &amount));
        }
        fields.push(("out_request_no", input.wire_refund_id));
        if let Some(reason) = reason {
            fields.push(("refund_reason", reason));
        }
        Ok(Next::Request(post(self.signed_form(
            method,
            biz(&fields),
            None,
            None,
        )?)))
    }
}
