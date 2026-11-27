# webhook-doctor

Capture, diagnose and replay webhooks from the command line. Python 3.11+, standard library only.

## The problem

A webhook integration breaks and the only evidence is "we never got the order" or a 500 in a log. The usual causes are small and hard to see:

- the sender changed `total_cents` from `4599` to `"4599"` and your handler accepted it with a 200
- a field you rely on arrived as `null`
- the signature header is missing, or was computed over a different body
- the receiver was slow, rate-limited the sender, or timed out

webhook-doctor records the exact request, checks it against a contract, names the JSON path that broke, and gives you a `curl` command that reproduces it.

## Quickstart

```bash
git clone https://github.com/Tune-0-Matic/webhook-doctor
cd webhook-doctor
pip install -e ".[dev]"

webhook-doctor demo                    # offline run over 4 bundled captures
python -m src.cli demo --format md     # same, as a Markdown incident report
```

Real traffic:

```bash
# 1. Capture: point the sender (or a tunnel) at the local receiver
webhook-doctor listen --port 8787 --save captures/

# 2. Diagnose against a contract. The HMAC secret is read from the env var the contract names.
export WEBHOOK_SECRET=...
webhook-doctor diagnose --capture captures/ --contract demo/order_contract.json --format md > incident.md

# 3. Replay against your handler with retries and exponential backoff
webhook-doctor replay --capture captures/20261126T101500_ab12cd34ef56.json \
  --target http://localhost:8000/webhook --retries 3 --header "Authorization: Bearer $TOKEN"
```

`replay --dry-run` shows the request and the `curl` reproducer without sending anything.

## Sample output

```
$ webhook-doctor demo
webhook-doctor: contract order.paid v2, 4 capture(s), 3 failing

PASS  01_healthy.json
  original delivery: HTTP 200 in 142 ms
  root cause: no problems found
  ...

FAIL  02_type_drift.json
  original delivery: HTTP 200 in 97 ms
  SEVERITY  KIND        PATH                      DETAIL
  error     type_drift  $.data.order.total_cents  $.data.order.total_cents is string "4599"; contract expects integer (number sent as a string)
  root cause: $.data.order.total_cents is string "4599"; contract expects integer (number sent as a string)
  reproduce:
    curl -sS -X POST http://localhost:8000/webhook \
      -H 'User-Agent: ShopHooks/2.4' \
      -H 'Content-Type: application/json' \
      -H 'X-Webhook-Id: whk_7f3a91c3' \
      -H 'X-Webhook-Signature: sha256=1cab98d6...' \
      --data-binary '{"id":"evt_8KZ2Q4","type":"order.paid",...}'

FAIL  03_missing_signature.json
  original delivery: HTTP 401 in 11 ms
  SEVERITY  KIND               PATH                         DETAIL
  error     missing_signature  headers.X-Webhook-Signature  signature header X-Webhook-Signature is missing
  error     http_status        response.status              receiver answered HTTP 401
  root cause: signature header X-Webhook-Signature is missing

FAIL  04_null_customer.json
  original delivery: HTTP 500 in 4210 ms
  SEVERITY  KIND             PATH                   DETAIL
  error     unexpected_null  $.data.order.customer  $.data.order.customer is null; contract expects object
  error     http_status      response.status        receiver answered HTTP 500
  warning   latency          response.latency_ms    took 4210 ms; budget is 3000 ms
  root cause: $.data.order.customer is null; contract expects object
```

## What it checks

| Kind | Meaning |
| --- | --- |
| `missing_field` | a `required` key is absent |
| `unexpected_null` | a value is `null` where the contract does not allow `"null"` |
| `type_drift` | wrong JSON type, flagged specially when a number arrives as a string |
| `missing_header` | a header listed in `headers.required` is absent |
| `missing_signature`, `malformed_signature`, `bad_signature` | HMAC-SHA256 over the raw body, hex or base64, optional prefix such as `sha256=` |
| `signature_unverified` | signature looks well formed but no secret was set (warning) |
| `http_status`, `rate_limited`, `timeout`, `delivery_error` | from the capture's `response` block: 4xx/5xx, 429 with `Retry-After` / `X-RateLimit-*`, failed deliveries |
| `latency` | `response.latency_ms` above the contract's `max_latency_ms` (warning) |

Findings are ordered so the most likely root cause comes first.

## Contracts

A contract is JSON with a JSON Schema subset for the body (`type`, `required`, `properties`, `items`; `type` may be a list such as `["string", "null"]`):

```json
{
  "name": "order.paid v2",
  "headers": {"required": ["Content-Type", "X-Webhook-Id"]},
  "signature": {"header": "X-Webhook-Signature", "prefix": "sha256=", "encoding": "hex", "secret_env": "WEBHOOK_SECRET"},
  "max_latency_ms": 3000,
  "body": {"type": "object", "required": ["id", "data"], "properties": {}}
}
```

See [demo/order_contract.json](demo/order_contract.json) for a full example. Secrets are only read from the environment, never from flags or files, so they stay out of shell history and reports.

## Captures

Each request becomes one JSON file: method, path, query, headers, timestamp, the raw body (exact bytes, so signatures can be re-checked) and the parsed JSON. `Authorization`, `X-Api-Key` and `Cookie` are replaced with `[REDACTED]` before anything is written, and `auth_headers_present` records which of them were sent. Replay and `curl` leave redacted headers out; add them back with `--header`.

A capture may also carry a `response` block (`status`, `headers`, `body`, `latency_ms`, `error`) describing the original delivery, for example copied from the sender's delivery log. `diagnose` checks it and `replay` diffs it against the new response.

The receiver binds to `127.0.0.1` by default. Use `--host 0.0.0.0` only when you mean to accept traffic from other machines.

## Replay

Retries happen on connection errors, timeouts and HTTP 408, 429, 500, 502, 503 and 504. The delay is `backoff * 2^attempt` seconds, or the receiver's `Retry-After` when it sends one, capped at 30 s. Only `http` and `https` targets are accepted. Each request has its own `--timeout`.

## Exit codes

| Code | `diagnose` / `demo` | `replay` |
| --- | --- | --- |
| 0 | no errors (warnings allowed) | final response was 2xx, or `--dry-run` |
| 1 | at least one error finding (`demo`: the self-check failed) | final response was not 2xx |
| 2 | bad arguments, unreadable file or invalid JSON | same |

## Development

```bash
pip install -e ".[dev]"
pytest -v
```

CI runs the suite and the demo on Ubuntu and Windows with Python 3.11 and 3.12. See [ARCHITECTURE.md](ARCHITECTURE.md) for how the modules fit together.

## Limits

- Chunked request bodies are not read by the receiver.
- `curl` reproducers use POSIX shell quoting and skip binary bodies.
- `webhook-doctor demo` finds its data next to the source tree, so it needs a checkout or an editable install.
