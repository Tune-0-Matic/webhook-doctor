"""Terminal (ANSI) and Markdown reports, curl reproducers and response diffs."""

import difflib
import json
import shlex

from .replay import request_headers, request_url

RESET = "\033[0m"
COLORS = {"error": "\033[31m", "warning": "\033[33m", "ok": "\033[32m", "dim": "\033[2m", "bold": "\033[1m"}


def paint(text, style, color):
    return f"{COLORS[style]}{text}{RESET}" if color else text


def curl_command(capture, target, headers=None):
    """POSIX-shell curl that resends the captured request. Redacted headers are left out."""
    method = shlex.quote(capture.get("method", "POST"))
    lines = [f"curl -sS -X {method} {shlex.quote(request_url(capture, target))}"]
    for key, value in request_headers(capture, headers).items():
        lines.append("-H " + shlex.quote(f"{key}: {value}"))
    if capture.get("body_raw"):
        lines.append("--data-binary " + shlex.quote(capture["body_raw"]))
    # shortcut: binary (base64) bodies are not inlined, write them to a file and use --data-binary @file if needed
    return " \\\n  ".join(lines)


def redacted_names(capture):
    return [name for name, present in capture.get("auth_headers_present", {}).items() if present]


def _pretty(body):
    try:
        return json.dumps(json.loads(body), indent=2, sort_keys=True).splitlines()
    except (TypeError, ValueError):
        return (body or "").splitlines()


def body_diff(before, after):
    return list(difflib.unified_diff(_pretty(before), _pretty(after), "original", "replay", lineterm=""))


def root_cause(findings):
    errors = [f for f in findings if f.severity == "error"]
    if errors:
        return errors[0].message
    if findings:
        return "no breaking problems; warnings only"
    return "no problems found"


def _status_text(response):
    if not response:
        return "n/a"
    if response.get("error"):
        return f"error: {response['error']}"
    return f"HTTP {response.get('status')}"


def _latency_text(response):
    latency = (response or {}).get("latency_ms")
    return "n/a" if latency is None else f"{latency:.0f} ms"


def _table(rows, color, styles=None):
    widths = [max(len(str(row[i])) for row in rows) for i in range(len(rows[0]))]
    lines = []
    for n, row in enumerate(rows):
        cells = [str(cell).ljust(widths[i]) for i, cell in enumerate(row)]
        style = "bold" if n == 0 else (styles or {}).get(n)
        if style:
            cells[0] = paint(cells[0], style, color)
        lines.append("  " + "  ".join(cells).rstrip())
    return lines


def _md_cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_diagnosis(items, contract_name, fmt="text", color=False):
    """`items`: dicts with name, capture, findings, curl."""
    failing = sum(any(f.severity == "error" for f in it["findings"]) for it in items)
    if fmt == "md":
        out = [
            "# Webhook diagnostic report", "",
            f"Contract: `{contract_name}` | Captures: {len(items)} | Failing: {failing}", "",
        ]
        for it in items:
            ok = not any(f.severity == "error" for f in it["findings"])
            out += [f"## {it['name']}: {'PASS' if ok else 'FAIL'}", "", f"**Root cause:** {root_cause(it['findings'])}", ""]
            response = it["capture"].get("response")
            if response:
                out += [f"**Original delivery:** {_status_text(response)} in {_latency_text(response)}", ""]
            if it["findings"]:
                out += ["| Severity | Kind | JSON path | Detail |", "| --- | --- | --- | --- |"]
                out += [f"| {f.severity} | {f.kind} | `{f.path}` | {_md_cell(f.message)} |" for f in it["findings"]]
                out.append("")
            out += ["Reproduce:", "", "```bash", it["curl"], "```", ""]
            hidden = redacted_names(it["capture"])
            if hidden:
                out += [f"Redacted at capture, add with `-H` if the receiver needs them: {', '.join(hidden)}", ""]
        return "\n".join(out)

    out = [paint(f"webhook-doctor: contract {contract_name}, {len(items)} capture(s), {failing} failing", "bold", color), ""]
    for it in items:
        ok = not any(f.severity == "error" for f in it["findings"])
        out.append(f"{paint('PASS' if ok else 'FAIL', 'ok' if ok else 'error', color)}  {it['name']}")
        response = it["capture"].get("response")
        if response:
            out.append(f"  original delivery: {_status_text(response)} in {_latency_text(response)}")
        if it["findings"]:
            rows = [("SEVERITY", "KIND", "PATH", "DETAIL")] + [(f.severity, f.kind, f.path, f.message) for f in it["findings"]]
            out += _table(rows, color, {i + 1: f.severity for i, f in enumerate(it["findings"])})
        out.append(f"  root cause: {root_cause(it['findings'])}")
        out.append(paint("  reproduce:", "dim", color))
        out += ["    " + line for line in it["curl"].splitlines()]
        hidden = redacted_names(it["capture"])
        if hidden:
            out.append(f"  redacted at capture (add with -H): {', '.join(hidden)}")
        out.append("")
    return "\n".join(out)


def render_replay(capture, result, fmt="text", color=False):
    original = capture.get("response")
    final = result["attempts"][-1] if result["attempts"] else None
    curl = curl_command(capture, result["url"], result["headers"])
    rows = [
        ("", "ORIGINAL", "REPLAY"),
        ("status", _status_text(original), _status_text(final) if final else "dry run"),
        ("latency", _latency_text(original), _latency_text(final)),
    ]
    attempts = [
        f"attempt {i + 1}: {_status_text(a)} in {_latency_text(a)}"
        + (f", retried after {result['delays'][i]:.2f}s" if i < len(result["delays"]) else "")
        for i, a in enumerate(result["attempts"])
    ]
    diff = body_diff(original.get("body"), final.get("body")) if original and final else []

    if fmt == "md":
        out = [f"# Replay of {capture.get('method', 'POST')} {capture.get('path', '')}", "", f"Target: `{result['url']}`", ""]
        out += ["| | Original | Replay |", "| --- | --- | --- |"]
        out += [f"| {r[0]} | {_md_cell(r[1])} | {_md_cell(r[2])} |" for r in rows[1:]]
        out.append("")
        if attempts:
            out += [f"- {a}" for a in attempts] + [""]
        if diff:
            out += ["Response body diff:", "", "```diff", *diff, "```", ""]
        out += ["Reproduce:", "", "```bash", curl, "```", ""]
        return "\n".join(out)

    title = "dry run (nothing sent)" if result["dry_run"] else f"replay -> {result['url']}"
    out = [paint(f"webhook-doctor: {title}", "bold", color), ""] + _table(rows, color) + [""]
    out += ["  " + a for a in attempts]
    if diff:
        out += ["", "  response body diff:"] + ["    " + line for line in diff]
    out += ["", paint("  reproduce:", "dim", color)] + ["    " + line for line in curl.splitlines()]
    return "\n".join(out) + "\n"
