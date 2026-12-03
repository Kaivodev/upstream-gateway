# Recording a payment role

Build the role at `dist/build/<manifest code>`. Use `pluginctl record --plugin plugins/<family>/<role> --recipe plugins/<family>/record/<role>.json --check-recipe` to validate declarations offline. For capture, replace `--check-recipe` with `--sim http://127.0.0.1:<port> --out <new directory>`. A development build with uncommitted provenance also needs `--allow-uncommitted`. The generated trade and verification recipes exercise the five lookup classifications against a synthetic peer.

## Recipe v1

Recipes are strict JSON objects. Member names are unique. Optional members can be omitted. Shape file paths resolve inside the family's `record/` directory.

| Member | Type and meaning |
| --- | --- |
| `version`, `role`, `account` | Integer `1`, source role `trade` or `verify`, synthetic simulator account identifier. |
| `endpoints` | Object mapping each manifest endpoint name to `"sim"`. Physical connections use the pinned IP loopback socket. |
| `credentials` | Object mapping each manifest credential to exactly one of `{"env":"KAIVO_RECORD_TRADE_TOKEN"}` and `{"sim":"field"}`. Environment names must match `^KAIVO_RECORD_[A-Z0-9_]{1,64}$`. The control token is reserved for the recorder. The simulator selector reads the selected account from `/__test/credentials`. Its bearer comes from the process variable `UPSTREAM_SIM_CONTROL_TOKEN`. |
| `credential_specs` | Optional object of replay generation specifications. Shared credentials support `{"format":"hex","bytes":32}`, `base64` or `alnum`. A public set uses e.g. `{"ids":["current","old"]}`. Omitted specifications are inferred from capture. |
| `config` | Optional object of public manifest configuration strings. |
| `public_identities` | Optional object keyed by a credential-endpoint field of the selected account. Each declaration requires an `expected` string, for example `{"pid":{"expected":"merchant-207","config":"merchant"}}`. The literal must contain 1–64 ASCII letters, digits, underscores or hyphens and pass the PEM armour check. The fetched string must match it byte for byte before any scenario runs. The optional `config` member binds the literal to a manifest config field. A declaration also makes `{{identity:pid}}` available in an expected wire header, decoded body or query, or a string in `expect.result`. |
| `buyer_inputs` | Optional map from a manifest buyer attribute to a synthetic generator of its declared type. Create and refund use the declared attribute type as the default generator for each required buyer attribute. Optional buyer attributes are omitted unless selected. Recipe input attributes contain only public values. |
| `shapes` | Optional map from a shape name to a relative JSON file. |
| `scenarios` | Ordered array covering the manifest's required `operation/case` names. Each object has `name` and `actions`, with optional UTC `clock`, 32-byte Base64 `random_seed` and exact Base64 `public_synthetic_state`. Declare inbound slots on the message shape. |

Identity field names containing `key`, `token`, `secret`, `private`, `password`, `passwd`, `mac`, `pem` or `signature` are refused case-insensitively. Known public simulator names such as `alipay_cert_sn` and `serial_no` are exact exceptions to this name filter only. Every literal must still match its fetched value. A declaration cannot select a manifest credential or a recipe credential source. Its literal must differ from every protected value across accounts and environment sources. For protected values of at least eight bytes, containment in either direction also fails.

### Actions and assertions

| Action | Members |
| --- | --- |
| `control` | `{"control":{"method":"PUT","path":"/__test/scenarios/demo/order","json":{"case":"success"}}}`. The JSON body is optional. The complete JSON string `"{{callback}}"` supplies the recorder listener's origin to an authenticated test control, so a peer can restrict its callback sender independently of business inputs. |
| `run` | `run` names a non-callback operation. `input` uses the v4 replay projection. `expect` asserts its classification. `response_shape` supplies one inline or named shape, or an array in response order. |
| `cashier` | `{"cashier":{"method":"GET","pointer":"/cashier_url"}}` extracts a URL from the preceding checked JSON response. The origin must be bound. |
| `wait_callback` | `{"wait_callback":{"path":"/callback/order","shape":"notice","ack":{"status":200,"body":"ok","content_type":"text/plain"}}}`. Register the path first by supplying `{{callback}}/callback/order` as a create or refund input's `callback_url`. |
| `route` | `{"route":true,"expect":{...}}` invokes content routing on the original delivery and retains the returned subject wire IDs. |
| `verify` | `{"verify":{"order":{...},"subject":{"kind":"order"}},"expect":{...}}`. URL routing uses the bound subject. Omit `subject` for content routing. Supply the bound refund for a refund delivery. |

Each `expect` declares `category`, `requests` and `responses`. Declare the exact `code` and `diagnostic` when present. `result`, `payment_status` and `binding` are optional assertions. Give the complete public `result` for an instruction, new upstream reference, movement, callback event or other free-form output. An abbreviated result can carry host-validated classifications and exact values already present on the order or refund. Fresh replay compares the complete projected outcome, including for negative cases.

### Inbound message shapes

A literal response has `status`, a lowercase `headers` object mapping names to ordered arrays, and a Base64 `body`. A callback has `method`, `path_suffix`, Base64 `raw_query`, `headers` and Base64 `body`. An implicit Content-Length must equal the captured size and an implicit Connection must be close. Dynamic responses retain the checked Connection header and retain an implicit Content-Length when the body stays byte-identical. A regenerated body omits the original implicit length. Explicit headers participate in exact matching.

For a dynamic message, wrap the expected shape in `{"wire":{...},"slots":[...],"buyer_fields":[...]}`. Both arrays are optional. The wire template contains the synthetic replacements and replay markers. Every other byte, key and repeated value must match. The enclosing run and response index or callback wait identifies the message. Slots are numbered from zero per emitted operation in declaration order, continuing across its responses.

| Slot member | Meaning |
| --- | --- |
| `at` | Whole slot location in this message. Use `{"header":"x-signature"}`, `{"body":true}`, `{"query":true}`, `{"json":"/resource/ciphertext"}` or `{"form":"sign"}`. Add `"query":true` to a form location for a callback query. Repeated header and form fields require an explicit zero-based `index` when selected individually. A JSON slot selects a string. A form location with `json` selects a JSON pointer inside the decoded field. |
| `op`, `algorithm`, `encoding` | `digest`, `hmac`, `rsa-sign` or `aead-seal`, a registered algorithm for that primitive, and `raw`, `hex`, `hex-upper`, `base64` or `base64url`. Binary output requires a byte body or query encoding. |
| `key` | HMAC and AES-GCM take a named shared credential, e.g. `{"secret":"resource","decode":"hex"}`. Optional whole-key `decode` is `hex` or padded standard `base64` and must match the credential generation format and size. |
| `credential`, `key_id` | RSA takes a manifest `rsa-public` credential or an `rsa-public-set` with a specified `key_id`. The recorder verifies with that public key. Replay generates a signing pair per ID. |
| `parts_from` | Ordered list of byte selectors. The recorder alone constructs the emitted `parts`. |
| `nonce_from`, `aad_from` | Required public byte selectors for AES-256-GCM. The nonce is 12 bytes. The authenticated plaintext, after declared substitutions, must equal the bytes specified by `parts_from`. |
| `buyer_fields`, `plaintext_buyer_fields` | `buyer_fields` belongs to the message wrapper. `plaintext_buyer_fields` belongs to the AEAD slot and addresses the opened bytes as a body. Each entry is `{"at":{...},"generator":"text"}`. |
| `defect` | Optional `"wrong-message"` for a signature/MAC/digest on a negative case. The observed value must fail independent verification. Replay computes the slot over a fixed synthetic prefix followed by the sanitized signing bytes. Invalid AEAD authentication always refuses the case. |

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
