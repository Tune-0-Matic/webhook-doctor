import shlex

from webhook_doctor.capture import REDACTED
from webhook_doctor.differ import diagnose
from webhook_doctor.reporter import body_diff, curl_command, render_diagnosis, render_replay

from .conftest import SECRET, make_capture


def test_curl_escapes_single_quotes_and_round_trips():
    cap = make_capture({"note": "it's $HOME `x`"}, sign=False)
    cmd = curl_command(cap, "http://localhost:8000/hook")
    args = shlex.split(cmd.replace(" \\\n  ", " "))
    assert args[:5] == ["curl", "-sS", "-X", "POST", "http://localhost:8000/hook"]
    assert args[args.index("--data-binary") + 1] == cap["body_raw"]


def test_curl_omits_redacted_and_hop_by_hop_headers():
    cap = make_capture({}, headers={"Authorization": REDACTED, "Host": "example.com"})
    cmd = curl_command(cap, "http://localhost/")
    assert "Authorization" not in cmd and "Host:" not in cmd and "Content-Length" not in cmd
    assert "'Content-Type: application/json'" in cmd


def test_markdown_report_has_root_cause_path_and_curl(contract, good_body):
    good_body["amount"] = "19.99"
    cap = make_capture(good_body)
    items = [{"name": "drift.json", "capture": cap, "findings": diagnose(cap, contract, SECRET),
              "curl": curl_command(cap, "http://localhost/hook")}]
    md = render_diagnosis(items, "test.event", fmt="md")
    assert "## drift.json: FAIL" in md
    assert "**Root cause:** $.amount is string" in md
    assert "| `$.amount` |" in md
    assert "```bash\ncurl -sS -X POST" in md


def test_text_report_has_no_ansi_without_color(contract, good_body):
    cap = make_capture(good_body)
    items = [{"name": "ok.json", "capture": cap, "findings": [], "curl": "curl x"}]
    assert "\033[" not in render_diagnosis(items, "c", color=False)
    assert "\033[" in render_diagnosis(items, "c", color=True)


def test_replay_report_side_by_side_and_body_diff():
    cap = make_capture({}, response={"status": 500, "body": '{"ok": false}', "latency_ms": 900})
    result = {"method": "POST", "url": "http://localhost/hook", "headers": {}, "dry_run": False, "delays": [0.5],
              "attempts": [{"status": 503, "body": "", "latency_ms": 5, "error": None},
                           {"status": 200, "body": '{"ok": true}', "latency_ms": 12, "error": None}]}
    text = render_replay(cap, result)
    assert "HTTP 500" in text and "HTTP 200" in text and "retried after 0.50s" in text
    assert '-  "ok": false' in text and '+  "ok": true' in text
    assert "| status | HTTP 500 | HTTP 200 |" in render_replay(cap, result, fmt="md")


def test_body_diff_empty_when_equal():
    assert body_diff('{"a": 1, "b": 2}', '{"b": 2, "a": 1}') == []
