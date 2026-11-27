# Architecture

Five modules, no third-party dependencies. Every stage reads and writes the same capture dict, so a file written by `listen` can be diagnosed, replayed, or edited by hand.

```mermaid
flowchart LR
    sender[Webhook sender] -->|HTTP| listen
    subgraph cli.py
        listen[listen]
        diagnose[diagnose / demo]
        replay_cmd[replay]
    end
    listen --> capture[capture.py<br/>redact headers, keep raw body]
    capture -->|JSON file| store[(captures/*.json)]
    store --> diagnose
    contract[(contract.json)] --> diagnose
    diagnose --> differ[differ.py<br/>schema, headers, HMAC, response]
    differ -->|findings| reporter
    store --> replay_cmd
    replay_cmd --> replay[replay.py<br/>retries, backoff, timeout]
    replay -->|HTTP| target[Your handler]
    replay -->|attempts| reporter[reporter.py<br/>ANSI table, Markdown, curl, diff]
    reporter --> out[Terminal / incident.md]
```

## Modules

**`webhook_doctor/capture.py`** turns an HTTP request into a capture dict. Sensitive headers are masked in `redact_headers` before `save_capture` writes anything. The raw body is kept as text, or base64 when it is not UTF-8, because HMAC checks and replays need the exact bytes. `raw_body` is the one place that turns a capture back into bytes. The receiver is a `ThreadingHTTPServer` that answers every method with 200 and caps bodies at 10 MB.

**`webhook_doctor/differ.py`** returns a list of `Finding(severity, kind, path, message)`. It has four independent checks:

- `check_schema` walks the body and the contract's JSON Schema subset together and builds paths such as `$.data.order.line_items[1].sku`. It stops at the first type mismatch on a node, so a `null` object is reported once rather than once per missing child.
- `check_headers` does case-insensitive presence checks.
- `check_signature` computes HMAC-SHA256 over `raw_body` and compares it with `hmac.compare_digest`.
- `check_response` reads the optional `response` block for status, rate-limit, timeout and latency problems.

`diagnose` runs all four and sorts the findings by a fixed priority. Signature and header problems come first because they usually explain the rest.

**`webhook_doctor/replay.py`** builds the outgoing request: captured headers without hop-by-hop or redacted ones, then `--header` overrides. It sends with retries. `send` and `sleep` are injected, so tests run the backoff logic without a network or a clock. `send_http` never raises for network problems. It returns them as a response with `status: None` and an `error`, the same shape `differ.check_response` reads.

**`webhook_doctor/reporter.py`** renders. Colour is applied after padding, so the ANSI codes don't break column alignment. The Markdown output escapes `|` in table cells. `curl_command` quotes every argument with `shlex.quote`, and a test round-trips it through `shlex.split`.

**`webhook_doctor/cli.py`** handles argparse and exit codes. It turns `OSError` and `ValueError` (which includes invalid JSON) into exit code 2. The HMAC secret comes from the environment variable named by the contract's `signature.secret_env`. `demo` uses a public test key that the bundled captures were signed with, and it fails if the healthy capture stops passing or a broken one stops failing.

## Design choices

- **Contracts are a JSON Schema subset, not full JSON Schema.** Full validation would need a dependency, and webhook breakages are almost always missing, null or retyped fields.
- **Captures are plain JSON files.** You can diff them, commit them as fixtures, and edit them by hand to build a failing case.
- **Redaction happens at capture time, not report time.** Credentials never reach the disk.
