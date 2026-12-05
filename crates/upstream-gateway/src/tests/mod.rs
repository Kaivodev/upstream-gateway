mod database;
mod unit;
pub(crate) mod v4;

use crate::{Gateway, VerifiedCaller, api::*};
use std::time::{Duration, Instant};
use tonic::Status;
use uuid::Uuid;

// Each callback has its own idempotency key so a cached result cannot mask a new claim.
pub(crate) async fn callback_rpcs(
    g: &Gateway,
    ctx: &OperationContext,
    raw: CallbackPayload,
) -> [Result<ExecutionResult, Status>; 2] {
    let caller = || VerifiedCaller::for_test("payment", Instant::now() + Duration::from_secs(10));
    let context = || {
        Some(OperationContext {
            idempotency_key: Uuid::now_v7().to_string(),
            ..ctx.clone()
        })
    };
    let route = g
        .route_callback(
            caller(),
            RouteCallbackRequest {
                context: context(),
                input: Some(raw.clone()),
            },
        )
        .await
        .map(|r| r.execution.unwrap());
    let verify = g
        .verify_callback(
            caller(),
            VerifyCallbackRequest {
                context: context(),
                input: Some(VerifyCallbackInput {
                    order_id: "order".into(),
                    money: Some(Money {
                        amount: "1".into(),
                        currency: "USD".into(),
                    }),
                    order_facts: Some(OrderFacts {
                        created_at: Some(prost_types::Timestamp {
                            seconds: 42,
                            nanos: 0,
                        }),
                        ..Default::default()
                    }),
                    raw: Some(raw),
                    ..Default::default()
                }),
            },
        )
        .await
        .map(|r| r.execution.unwrap());
    [route, verify]
}

pub(crate) fn callback_boundaries(v4: bool) -> Vec<(&'static str, CallbackPayload, bool)> {
    let raw = CallbackPayload {
        method: "POST".into(),
        ..Default::default()
    };
    let method = |len| CallbackPayload {
        method: "M".repeat(len),
        ..raw.clone()
    };
    let suffix = |len| CallbackPayload {
        path_suffix: Some("p".repeat(len)),
        ..raw.clone()
    };
    vec![
        (
            "body 65537",
            CallbackPayload {
                body: vec![b'b'; 65_537],
                ..raw.clone()
            },
            false,
        ),
        (
            "query 16385",
            CallbackPayload {
                raw_query: vec![b'q'; 16_385],
                ..raw.clone()
            },
            false,
        ),
        ("method 256", method(256), true),
        ("method 257", method(257), false),
        ("suffix 200", suffix(200), true),
        ("suffix 201", suffix(201), !v4),
        ("long suffix", suffix(4096), !v4),
    ]
}
