# REST Bearer

ABI v4 family for the fictional REST Bearer v1 upstream. The trade package is `rest_bearer`. The independent verification package is `rest_bearer_verify`. Both speak UTF-8 JSON over a single configured HTTP endpoint and use CNY minor units at the component boundary.

| Provenance | Evidence |
| --- | --- |
| [protocol] | Sections 1–7 of the frozen Chinese `upstream-sim/docs/rest-bearer.md` define the wire protocol. |
| [standard] | [Plugin standard](../../spec/plugin-standard.md), the v4 WIT and the registries define the host checks and the public results. |
| [sim] | The [recording guide](record/README.md) describes the simulator controls, identity binding and capture procedure. |
| [tested] | The native protocol tests use synthetic inputs. The trade and verification fixtures come from the loopback simulator. |

## Configuration and authority

| Input | Trade | Verification |
| --- | --- | --- |
| `base_url` | Required endpoint base for `api`. The manifest lists the exact host `sim.beta.kaivoo.ai`. | Same endpoint. |
| `account` | Required public account, exactly `acct_` followed by 16 lowercase hex digits. Every accepted charge, refund and event must belong to it. Protocol error envelopes have no account field. | Same check on every object, including parent lookups. |
| Bearer credential | `trade_token` in the Authorization header. | `read_token` in the Authorization header, on GET only. |
| Webhook credential | `webhook_secret`, 64 hex characters encoding 32 bytes. The host decodes it and computes HMAC-SHA256. | None. |
| `order.subject` | Optional public description of 1–128 characters on create. The default is the wire reference. | None. |

Use the owner-issued, order-bound callback URL on create. Each refund inherits the parent's URL. Deployment may explicitly enable a local development origin. The recorder connects to its separately supplied loopback simulator.

**S9a identifier decision.** The plugin uses a subset of the upstream's reference alphabet. Both order and refund rules use identity mapping, `token` and a maximum of 64 bytes. The host generates 1–64 ASCII letters, digits, hyphens or underscores. The upstream also permits periods. Platform IDs do not contain periods. Owners allocate distinct merchant references across payments and refunds within an account.

## Capabilities

| Role | Declaration | Reason |
| --- | --- | --- |
| Trade | `create_payment`, `query_payment`, `close_payment`, `create_refund`, `query_refund`, `callback` | Charge creation, merchant-reference lookup, explicit cancellation, partial refunds and authenticated order notifications. |
| Verification | `query_payment`, `query_refund` | The verification component exports only the two lookups. The same GET collection route can resolve the parent before interpreting a refund. |
| Both | `http.secret-header@1`, `create.late-upstream-id@1` | The host supplies the role's bearer token. An open or provisional charge can have a new upstream ID on every read, including a verification query. |
| Trade | `instruction.redirect@1`, `instruction.qr@1`, `create.deferred@1` | The upstream supplies a redirect or QR content on an open charge. An idempotent create may return an existing provisional payment with no usable instruction. |
| Trade | `callback.route-url@1`, `callback.event-payment@1`, `crypto.hmac@1` | The owner routes both notification types to the parent payment. The guest authenticates the delivery and exports one payment event. |

## Protocol mapping

| Frozen provision | Behavior and implementation |
| --- | --- |
| §§1–2, wire data | Strict SDK JSON parsing detects duplicate keys. Money fields require strings with exactly two fractional digits. Charge amounts are positive, refund amounts carry a minus on the wire, and balance checks use decimal minor units up to the ABI limit of 78 digits. Dates require UTC `Z` and three fractional digits. Object IDs, currency, account and merchant reference are checked before binding. [Wire parsing](protocol/src/wire.rs) |
| §4.2, create | POST `/v1/payments` with the order wire ID, CNY, method, description and original notify URL. Sale supports `alipay`, `wxpay` and `bank`. With an owner deadline, whole seconds from immutable dispatch time determine `expires_in` (60–86400). Otherwise the upstream default is 900 seconds. A new charge returns 201. An identical create may return the current object with 200. [Requests](protocol/src/lib.rs) |
| §§4.1, 4.3–4.4, query | GET `/v1/payments?merchant_reference=…`. Require a singleton result or classify an empty list as absent. Validate the object in the list. Publish a new upstream ID only for a confirmed paid charge or a consistent expired/cancelled charge. Verification and callbacks omit buyer instructions. [Requests](protocol/src/lib.rs) · [Observations](protocol/src/observation.rs) |
| §4.4, parts and provisional confirmation | Open and provisional paid observations stay pending. Nonzero parts yield timestamped gross charges. Provisional charges and fees are nonfinal. A rollback can clear all parts. The upstream can hold a provisional payment for up to 600 seconds. Final confirmation uses its explicit flag. A partial payment can stay open past expiry, and a later confirmed payment can follow a closed or stale read. The plugin infers neither closure nor confirmation from elapsed time. [Observations](protocol/src/observation.rs) |
| §§4–5, fees and returns | Sum parts against `received`, check `net + fee = received`, and keep fees separate from the order amount. A positive cumulative `refunded` value gives a nonfinal refund movement and an unknown payment status. The parent still reports paid upstream and its aggregate can decrease after a bank return. Individual refund queries supply the current refund state. [Observations](protocol/src/observation.rs) |
| §4.5, cancel | Read the current charge by merchant reference, then POST `{}` to its ID's cancel route. A documented 404 on that POST permits one new lookup and one new cancel, within four exchanges. A second stale ID yields unknown. Ambiguous transport and server failures terminate the operation. [Requests](protocol/src/lib.rs) |
| §§5.1–5.2, refunds | POST a negative amount, distinct refund wire reference, fixed parent ID and optional reason. If the owner lacks the parent ID, look it up and validate its charge first. Query the refund by its own wire reference. Check the account, parent ID, refund wire ID, any known fixed refund ID, and the individually observed money. The host checks observed money against the owner. The result preserves the owner's cumulative total. [Requests](protocol/src/lib.rs) · [Observations](protocol/src/observation.rs) |
| §3, dispatch outcomes | A matching 400, 401 or 422 error envelope is an explicit rejection. A supported absent payment query returns `not_found`. Other missing resources use `resource_not_found`, subject to the stale-cancel rule. A 409 `reference_conflict` returns unknown and the owner queries the same merchant reference. All 5xx, including empty or malformed responses, are unknown. The host classifies disconnects and timeouts. Provider message text stays out of diagnostics. [Response classification](protocol/src/wire.rs) |

## Notifications

**S9a callback decision.** The manifest declares payment events only. The standard's URL-routing mode resolves the order before the component runs. The component's route export reports `url_routing_required` on a direct call. Verification matches an optional routed wire ID against the owner order.

For each POST, verification requires one value for each signed header, an event ID equal to `Rb-Delivery`, and a decimal Unix millisecond timestamp within 300 seconds of host time. The host computes HMAC-SHA256 with the hex-decoded secret over the exact bytes of `timestamp:delivery:body`. The plugin checks the literal `hmac-sha256=` prefix and lowercase hex, then compares the 32-byte MAC with the host's constant-time equality function. A successful delivery selects the empty HTTP 204 acknowledgement. [Callback verification](protocol/src/callback.rs)

- `payment.updated` must name the order's merchant reference and configured account. The signed charge snapshot produces the payment observation. A contradictory closed snapshot with a payment time produces unknown.
- `refund.updated` names the refund's merchant reference. The guest checks the signed account and fixed `parent_id` against the owner-bound payment, then emits an unknown payment event with reference binding and no movements. A missing trusted parent ID or a parent mismatch fails verification. This prevents a valid notification replayed to another order URL from being accepted as its refund hint.
- Delivery can be delayed, duplicated, reordered or lost. Retries can continue for 24 hours. The original `event_id` and event creation time survive retries. The signed delivery timestamp can change on each attempt. A verified callback triggers an owner query.

## Known gaps

1. **Refund finality.** The plugin reports each observed pending, succeeded or failed refund. A succeeded refund may change to failed within seven days. ABI v4 carries the current status and success time and has no separate refund-finality field. The owner's subsequent queries decide finality.
2. **Event ordering.** The guest validates the positive `object.sequence`. The typed event and gateway callback result have no sequence field. The owner can deduplicate by event ID and query on duplicate, late or out-of-order deliveries. Local process state cannot establish the latest event across invocations.

## Recorded scenarios

[sim] The 42 trade scenarios produce 82 fixtures, including intermediate operations. The 13 verification scenarios produce 13 GET-only fixtures.

| Operation | Trade recipe | Verification recipe |
| --- | --- | --- |
| Create payment | Redirect, QR, idempotent deferred create during provisional confirmation, rejection, timeout, malformed unsigned response | — |
| Query payment | Success, absence, timeout, malformed unsigned response, amount mismatch, wrong payee, query after conflict or unknown create, provisional rollback observations, cancelled with a payment time | Success, late payment after cancel, absence, timeout, malformed unsigned response, amount mismatch, wrong payee, expired with a payment time |
| Close payment | Success after lookup, explicit refusal, interrupted lookup | — |
| Create refund | Partial success, amount exceeded, disconnect, malformed unsigned response | — |
| Query refund | Success, absence, timeout, malformed unsigned response, amount mismatch, follow-ups to three uncertain creates, linked partial refunds, pending → succeeded → failed | Success, absence, timeout, malformed unsigned response, amount mismatch |
| Verify callback | Success, bad signature, wrong payee, amount mismatch, duplicate, out of order, expired with a payment time, refund hint with a bound parent, refusal when the parent binding is missing | — |

Unsigned query mutations remove the bound order reference and substitute the public account. A signed refund notification with its own merchant reference exercises the missing-order-ID control. Native tests also cover a charge event with its merchant reference removed. Both recorded queries and the signed payment callback preserve the contradictory payment time and report `unknown` with no movements. [Tests](protocol/src/tests.rs) · [Trade declarations](trade/conformance.json) · [Verification declarations](verify/conformance.json)

## Offline checks

Run `CONFORMANCE_STRICT_FAMILIES=1 sh plugins/rest-bearer/ci/check.sh --allow-uncommitted` from the repository root. It checks formatting, protocol tests, native and component Clippy, both recipes, source and build lint, packaging, replay and conformance. It reports findings for both roles and requires zero findings to pass.
