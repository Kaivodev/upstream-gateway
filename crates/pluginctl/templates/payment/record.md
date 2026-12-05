# Recording a payment role

Build the role at `dist/build/<manifest code>`. Use `pluginctl record --plugin plugins/<family>/<role> --recipe plugins/<family>/record/<role>.json --check-recipe` to validate declarations offline. For capture, replace `--check-recipe` with `--sim http://127.0.0.1:<port> --out <new directory>`. A development build with uncommitted provenance also needs `--allow-uncommitted`. The generated trade and verification recipes exercise the five lookup classifications against a synthetic peer, plus the `query_payment/missing_order_id` semantic control. Each role's `conformance.json` declares that the synthetic lookup can report only `pending`, so it cannot express a closed payment, and that it carries no payee: the merchant's own bearer token binds the response. A real family replaces these facts with its protocol's own, with evidence.

The recorder’s diagnostic mode adds one stderr line before the usual error. The shared CLI parser still needs to expose this mode as `pluginctl record --diagnose`. A missing selector produces a line like this.

```text
record: diagnose scenario=3 action=1 check=slot path=scenarios[3].actions[1].response_shape.slots[0].parts_from[2]
```

Coordinates and byte offsets start at zero. A dash marks a check outside a scenario or action, such as publication. A shape mismatch can identify a reviewed lowercase header, a wire-only header's index in sorted normalized headers, or the first differing byte in the decoded body after declared substitutions. A selector path follows the resolved shape at its recipe use site. The diagnostic contains only the check and its location.

## Recipe v1

Recipes are strict JSON objects. Member names are unique. Optional members can be omitted. Shape file paths resolve inside the family's `record/` directory.

| Member | Type and meaning |
| --- | --- |
| `version`, `role`, `account` | Integer `1`, source role `trade` or `verify`, synthetic simulator account identifier. |
| `endpoints` | Object mapping each manifest endpoint name to `"sim"`. Physical connections use the pinned IP loopback socket. |
| `credentials` | Object mapping each manifest credential to one source. Use `{"env":"KAIVO_RECORD_TRADE_TOKEN"}`, `{"sim":"field"}` or, for an `rsa-public-set`, `{"sim_set":{"public-id":"pem_field"}}`. Environment names must match `^KAIVO_RECORD_[A-Z0-9_]{1,64}$`. The control token is reserved for the recorder. Both simulator sources read the selected account from `/__test/credentials`. Capture uses `UPSTREAM_SIM_CONTROL_TOKEN` for these reads. |
| `credential_specs` | Optional object of replay generation specifications. Shared credentials support `{"format":"hex","bytes":32}`, `base64` or `alnum`. A public set uses e.g. `{"ids":["current","old"]}`. Omitted specifications are inferred from capture. |
| `config` | Optional object of public manifest configuration strings. |
| `public_identities` | Optional object keyed by a credential-endpoint field of the selected account. Each declaration requires an `expected` string, for example `{"pid":{"expected":"merchant-207","config":"merchant"}}`. The literal must contain 1–64 ASCII letters, digits, underscores or hyphens and pass the PEM armour check. The fetched string must match it byte for byte before any scenario runs. The optional `config` member binds the literal to a manifest config field. A declaration also makes `{{identity:pid}}` available in an expected wire header, decoded body or query, or a string in `expect.result`. |
| `buyer_inputs` | Optional map from a manifest buyer attribute to a synthetic generator of its declared type. Create and refund use the declared attribute type as the default generator for each required buyer attribute. Optional buyer attributes are omitted unless selected. Recipe input attributes contain only public values. |
| `shapes` | Optional map from a shape name to a relative JSON file. |
| `scenarios` | Ordered array covering the manifest's required `operation/case` names. Each object has `name` and `actions`, with optional `config`, UTC `clock`, 32-byte Base64 `random_seed` and exact Base64 `public_synthetic_state`. Declare inbound slots on the message shape. |

A scenario's `config` is an optional object mapping manifest config keys to strings. A supplied key replaces or adds a value for that scenario. Omitted keys inherit their recipe values. Key removal and overrides of keys bound by `public_identities.*.config` are refused. `--check-recipe` validates each merged map against the manifest, including required keys and value rules. Before the first action, capture scans both recipe and scenario config values for every protected spelling, including embedded hex, base64 and percent encodings. Every guest operation and its fixture uses the merged map, including driver operations.

For an Alipay trade recipe, set `"config": {"create_mode": "precreate"}` at the top level. Set `"config": {"create_mode": "page_pay"}` only on the scenario named `create_payment/success`, which expects zero requests. The other scenarios inherit `precreate`, including those that need a `qr_code` for the `cashier` action.

Identity field names containing `key`, `token`, `secret`, `private`, `password`, `passwd`, `mac`, `pem` or `signature` are refused case-insensitively. Known public simulator names such as `alipay_cert_sn` and `serial_no` are exact exceptions to this name filter only. Every literal must still match its fetched value. A declaration cannot select a manifest credential or a recipe credential source. Its literal must differ from every protected value across accounts and environment sources. For protected values of at least eight bytes, containment in either direction also fails.

In the selected simulator account, capture protects undeclared fields even when their values are short. In sibling accounts, capture registers a value if it is at least 16 bytes long, has a PEM header or parses as a DER key. This rule applies to nested fields and uses the value alone.

### Actions and assertions

| Action | Members |
| --- | --- |
| `control` | `{"control":{"method":"PUT","path":"/__test/scenarios/demo/order","json":{"case":"success"}}}`. The JSON body is optional. The complete JSON string `"{{callback}}"` supplies the recorder listener's origin to an authenticated test control, so a peer can restrict its callback sender independently of business inputs. |
| `run` | `run` names a non-callback operation. `input` uses the v4 replay projection. `expect` asserts its classification. `response_shape` supplies one inline or named shape, or an array in response order. |
| `cashier` | `{"cashier":{"method":"GET","pointer":"/cashier_url"}}` extracts a URL from the preceding checked JSON response. The origin must be bound. |
| `wait_callback` | `{"wait_callback":{"path":"/callback/order","shape":"notice","ack":{"status":200,"body":"ok","content_type":"text/plain"}}}`. Register the path first by supplying `{{callback}}/callback/order` as a create or refund input's `callback_url`. |
| `route` | `{"route":true,"expect":{...}}` invokes content routing on the original delivery and retains the returned subject wire IDs. |
| `verify` | `{"verify":{"order":{...},"subject":{"kind":"order"}},"expect":{...}}`. URL routing uses the bound subject. Omit `subject` for content routing. Supply the bound refund for a refund delivery. |

Supplying `{{callback}}/callback/order` in an input registers the path even when the scenario ends without a callback. This lets a WeChat Native create supply its required notification URL in rejected, disconnect, close-prefix and query-prefix scenarios. A URL-routed path binds one order. Content routing can share `/callback` across orders. Declare a wait for each expected delivery. An unconsumed delivery fails the recording before publication.

Each `expect` declares `category`, `requests` and `responses`. Declare the exact `code` and `diagnostic` when present. `result`, `payment_status` and `binding` are optional assertions. Give the complete public `result` for an instruction, new upstream reference, movement, callback event or other free-form output. An abbreviated result can carry host-validated classifications and exact values already present on the order or refund. Fresh replay compares the complete projected outcome, including for negative cases.

### Inbound message shapes

A literal response has `status`, a lowercase `headers` object mapping names to ordered arrays, and a Base64 `body`. A callback has `method`, `path_suffix`, Base64 `raw_query`, `headers` and Base64 `body`. An implicit Content-Length must equal the captured size and an implicit Connection must be close. Dynamic responses retain the checked Connection header and retain an implicit Content-Length when the body stays byte-identical. A regenerated body omits the original implicit length. Explicit headers participate in exact matching.

In JSON, form, query and header shapes, signature-related names ending in `type`, `method`, `alg` or `algorithm` after an underscore or hyphen (case-insensitive) can carry a fixed, nonblank label of up to 32 printable ASCII characters. Hyphens, underscores, periods and spaces separate runs. Each run may contain at most 15 characters from `[A-Za-z0-9+/=]`. For example, declare `sign_type=RSA` for EPay V2 or `sign_type=RSA2` for Alipay. The label participates in exact wire matching and the protected-value scan. WeChat v3 declares `wechatpay-signature-type` with the exact literal `WECHATPAY2-SHA256-RSA2048`. The fields `sign` and `wechatpay-signature` require verified slots.

For a dynamic message, wrap the expected shape in `{"wire":{...},"slots":[...],"buyer_fields":[...]}`. Both arrays are optional. The wire template contains the synthetic replacements and replay markers. Every other byte, key and repeated value must match. The enclosing run and response index or callback wait identifies the message. Slots are numbered from zero per emitted operation in declaration order, continuing across its responses.

| Slot member | Meaning |
| --- | --- |
| `at` | Slot location in this message. Use `{"header":"x-signature"}`, `{"body":true}`, `{"query":true}`, `{"json":"/resource/ciphertext"}` or `{"form":"sign"}`. Add `"query":true` to a form location for a callback query. Repeated header and form fields require an explicit zero-based `index` when selected individually. A JSON slot selects a string. A form location with `json` selects a JSON pointer inside the decoded field. |
| `op`, `algorithm`, `encoding` | `digest`, `hmac`, `rsa-sign` or `aead-seal`, a registered algorithm for that primitive, and `raw`, `hex`, `hex-upper`, `base64` or `base64url`. Binary output requires a byte body or query encoding. |
| `key` | HMAC and AES-GCM take a named shared credential, e.g. `{"secret":"resource","decode":"hex"}`. Optional whole-key `decode` is `hex` or padded standard `base64` and must match the credential generation format and size. |
| `credential`, `key_id` | RSA takes a manifest `rsa-public` credential or an `rsa-public-set` with a specified `key_id`. The recorder verifies with that public key. Replay generates a signing pair per ID. |
| `parts_from` | Ordered list of byte selectors. The recorder alone constructs the emitted `parts`. |
| `nonce_from`, `aad_from` | Required public byte selectors for AES-256-GCM. The nonce is 12 bytes. The authenticated plaintext, after declared substitutions, must equal the bytes specified by `parts_from`. |
| `buyer_fields`, `plaintext_buyer_fields` | `buyer_fields` belongs to the message wrapper. `plaintext_buyer_fields` belongs to the AEAD slot and addresses the opened bytes as a body. Each entry is `{"at":{...},"generator":"text"}`. |
| `defect` | Optional `"wrong-message"` for a signature/MAC/digest on a negative case. The observed value must fail independent verification. Replay computes the slot over a fixed synthetic prefix followed by the sanitized signing bytes. Invalid AEAD authentication always refuses the case. |

A header selector may declare a fixed public prefix, for example `{"header":"Rb-Signature","prefix":"hmac-sha256="}`. Use 1–64 printable ASCII bytes (space through `~`). The selected value must start with those exact bytes, including case and spaces. With `"encoding":"hex"`, the recorder decodes, verifies and protects only the hex after the prefix. The wire template and published fixture contain `hmac-sha256={{slot:0}}` for slot zero. Omitting `prefix` selects the whole header value.

A byte selector can be a wire location, `{"literal":"Cg=="}` for public Base64 bytes, `{"slot":0}` for a preceding slot's encoded output, or a named secret operand in `parts_from`. A JSON selector returns the exact value span, including quotes on strings. The selector `{"json_string":"/resource/nonce"}` reads the decoded contents of a JSON string for protocols that use those bytes as the nonce or AAD. Form selectors decode percent escapes and retain wire order. For signing multiple pairs, use `{"fields":{"source":"body","exclude":["sign","sign_type"],"separator":"&","sort":true,"omit_empty":true}}`. `source` is `body` or `query`. `sort` and `omit_empty` default to false. Sorting is stable by decoded name. Each retained pair contributes decoded `name=value` bytes by default. Set `"encoded":true` inside `fields` to copy each retained pair exactly as transmitted, including the original escaping of names and values. Exclusion and sorting still use decoded names. For the form-MD5 callback use `{"fields":{"source":"body","exclude":["sign"],"separator":"&","sort":true,"encoded":true}}`, then append the literal `&key=` and the secret operand. A wire value such as `paid_at=12%3A34%3A56` keeps both `%3A` escapes in the signing input.

The generators `text` and `token` produce `test-buyer`. `digits` produces the string `700001`, `ip` produces `127.0.0.2`, `https_url` produces `https://buyer.example.test/`, and `email` produces `buyer@example.test`. Manifest enum inputs use the first declared value. Text, token and digit input generators respect the manifest length bound. JSON fields also support `integer` (700001) and `boolean` (false). Substitution preserves the JSON scalar type. Original buyer values stay in the protected inventory through publication.

Use `{{slot:N}}` in headers and raw bodies, `{{slot:N:json}}` inside a JSON string, and `{{slot:N:query}}` for query-encoded bytes in a form or query. The writer applies replay's three cumulative 1 MiB budgets per fixture for slot inputs, encoded outputs and expansion. Inputs include shared key bytes, nonce, AAD and every repeated operand. A missing or ambiguous selector reports trusted recipe indices and leaves the output parent untouched.

### Signed response example

Use this object as a run's `response_shape`. The body template decodes to `{ "response" : {"buyer":"test-buyer","amount":"73"} }`. The public set credential is named `platform`. The upstream signs the exact `response` node. Its recorded and synthetic representations can differ in the buyer string.

```json
{
  "wire": {
    "status": 200,
    "headers": {
      "x-signature": [
        "{{slot:0}}"
      ]
    },
    "body": "eyAicmVzcG9uc2UiIDogeyJidXllciI6InRlc3QtYnV5ZXIiLCJhbW91bnQiOiI3MyJ9IH0="
  },
  "buyer_fields": [
    {
      "at": {
        "json": "/response/buyer"
      },
      "generator": "text"
    }
  ],
  "slots": [
    {
      "at": {
        "header": "x-signature"
      },
      "op": "rsa-sign",
      "algorithm": "rsa-pkcs1-sha256",
      "encoding": "base64",
      "credential": "platform",
      "key_id": "current",
      "parts_from": [
        {
          "json": "/response"
        }
      ]
    }
  ]
}
```

### Encrypted callback example

Use this object as a `wait_callback.shape`. The manifest declares the `platform` public set and a shared `resource` credential with format `hex` and 32 decoded bytes. The JSON envelope includes a newline on each side of the resource line. Slot 0 seals the approved plaintext. Slot 1 signs the complete envelope, so its fixture parts are the exact prefix, `{"slot":0}` and the exact suffix. The query transports the RSA signature bytes with percent encoding.

```json
{
  "wire": {
    "method": "POST",
    "path_suffix": "test",
    "raw_query": "c2lnbj17e3Nsb3Q6MTpxdWVyeX19",
    "headers": {
      "content-type": [
        "application/json"
      ],
      "x-key-id": [
        "current"
      ]
    },
    "body": "ewogInJlc291cmNlIiA6IHsibm9uY2UiOiJ0ZXN0LW5vbmNlLUEiLCAiY2lwaGVydGV4dCIgOiAie3tzbG90OjA6anNvbn19In0gfQo="
  },
  "slots": [
    {
      "at": {
        "json": "/resource/ciphertext"
      },
      "op": "aead-seal",
      "algorithm": "aes-256-gcm",
      "encoding": "base64",
      "key": {
        "secret": "resource",
        "decode": "hex"
      },
      "nonce_from": {
        "json_string": "/resource/nonce"
      },
      "aad_from": {
        "literal": "cmVjZWlwdA=="
      },
      "parts_from": [
        {
          "literal": "eyAiYnV5ZXIiOiJ0ZXN0LWJ1eWVyIiwgIm9yZGVyIjoib3JkZXItaWQiIH0="
        }
      ],
      "plaintext_buyer_fields": [
        {
          "at": {
            "json": "/buyer"
          },
          "generator": "text"
        }
      ]
    },
    {
      "at": {
        "form": "sign",
        "query": true
      },
      "op": "rsa-sign",
      "algorithm": "rsa-pkcs1-sha256",
      "encoding": "raw",
      "credential": "platform",
      "key_id": "current",
      "parts_from": [
        {
          "body": true
        }
      ]
    }
  ]
}
```

### Public verification key sets

Use `sim_set` to assemble one to four RSA public keys from separate PEM fields under the recipe’s `account` in the credential reply. Each member name is a literal key ID or a complete `{{identity:field}}` reference. The prefix `{{identity:` is reserved for references. A reference resolves to the declared `expected` string during offline recipe checking. Capture verifies that the selected account returned that exact string. Each member value names a field directly on the same account. A missing field or an invalid RSA public key PEM fails capture.

The resolved IDs must be unique and contain 1–128 visible ASCII characters with no whitespace. Each ID passes the public identity overlap check against the complete credential inventory. If the credential reply also returns an ID in a separate field, declare that field in `public_identities` with its exact `expected` value. The recorder publishes these selectors in the fixture’s `credentials.<name>.ids`, inferred during capture or matched against the recipe’s `credential_specs.<name>.ids`. For both stored and assembled sets, the scanner protects each PEM, the DER bytes and their base64 spelling, including 40-character base64 fragments. A single `rsa-public` key has the same protection.

A WeChat-style credential declaration can mix a literal ID with a serial supplied by the selected account. In this example the response shape can declare `"headers":{"wechatpay-serial":["{{identity:upstream_serial_no}}"]}`.

```json
{
  "public_identities": {
    "upstream_serial_no": {"expected": "WX_SERIAL_0002"}
  },
  "credentials": {
    "upstream": {
      "sim_set": {
        "PUB_KEY_ID_0001": "upstream_public_key_pem",
        "{{identity:upstream_serial_no}}": "upstream_secondary_public_key_pem"
      }
    }
  }
}
```

An Alipay-style recipe can use the certificate serial as the selector. This fragment also binds it to a manifest config key of the same name. The RSA signature slot uses `"credential":"upstream","key_id":"ALIPAY_CERT_0001"`. The guest can verify with that ID or omit the selector to try the set.

```json
{
  "public_identities": {
    "upstream_cert_sn": {"expected": "ALIPAY_CERT_0001", "config": "upstream_cert_sn"}
  },
  "credentials": {
    "upstream": {"sim_set": {"{{identity:upstream_cert_sn}}": "upstream_public_key_pem"}}
  }
}
```
