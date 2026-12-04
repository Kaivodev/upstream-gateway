# Input attributes

Owners supply these values from known order facts. Authors declare the names their
operation consumes, accepted types and bounds, requiredness and buyer privacy in
the manifest. The host validates the family declaration. Registration here is
advisory. The repository check warns about an unfamiliar name. A corresponding
warning in `pluginctl` is not yet implemented in rc.1.

| Name | Expected type | Privacy | Meaning |
| --- | --- | --- | --- |
| `buyer.ip` | `ip` | `buyer` | Client IP address observed for this buyer. |
| `buyer.device` | `enum` or `token` | `buyer` | Client environment. Use an enum for a protocol with a fixed device vocabulary. |
| `buyer.user_agent` | `text` | `buyer` | Client user-agent string, with a declared length limit. |
| `order.subject` | `text` | Omitted for a public subject | Short order description suitable for the upstream. |
| `order.return_url` | `https_url` | Omitted for a public URL | Browser destination after the buyer finishes at the upstream. |

The closed type set is `ip`, `enum`, `token`, `digits`, `https_url` and `text`.
Set `privacy` to `buyer` for buyer information. Omit the member otherwise.
Attribute values and declared enum choices are strings.
