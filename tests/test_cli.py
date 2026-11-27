import shutil

import pytest

from webhook_doctor.cli import DEMO_DIR, main

CONTRACT = str(DEMO_DIR / "order_contract.json")
CAPTURES = DEMO_DIR / "captures"


def test_demo_exits_zero_and_reports_every_failure(capsys):
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "4 capture(s), 3 failing" in out
    assert "PASS  01_healthy.json" in out
    assert "$.data.order.total_cents" in out and "number sent as a string" in out
    assert "signature header X-Webhook-Signature is missing" in out
    assert "$.data.order.customer is null" in out
    assert out.count("curl -sS -X POST") == 4


def test_demo_markdown(capsys):
    assert main(["demo", "--format", "md"]) == 0
    assert capsys.readouterr().out.startswith("# Webhook diagnostic report")


def test_diagnose_healthy_capture_exits_zero(monkeypatch, capsys):
    monkeypatch.setenv("WEBHOOK_SECRET", "demo-signing-key")
    assert main(["diagnose", "--capture", str(CAPTURES / "01_healthy.json"), "--contract", CONTRACT]) == 0
    assert "root cause: no problems found" in capsys.readouterr().out


def test_diagnose_without_secret_warns_but_passes(monkeypatch, capsys):
    monkeypatch.delenv("WEBHOOK_SECRET", raising=False)
    assert main(["diagnose", "--capture", str(CAPTURES / "01_healthy.json"), "--contract", CONTRACT]) == 0
    assert "set WEBHOOK_SECRET" in capsys.readouterr().out


def test_diagnose_wrong_secret_fails(monkeypatch, capsys):
    monkeypatch.setenv("WEBHOOK_SECRET", "not-the-key")
    assert main(["diagnose", "--capture", str(CAPTURES / "01_healthy.json"), "--contract", CONTRACT]) == 1
    assert "bad_signature" in capsys.readouterr().out


def test_diagnose_directory_with_failures_exits_one(capsys):
    assert main(["diagnose", "--capture", str(CAPTURES), "--contract", CONTRACT]) == 1


def test_missing_file_exits_two(capsys):
    assert main(["diagnose", "--capture", "nope.json", "--contract", CONTRACT]) == 2
    assert "error:" in capsys.readouterr().err


def test_bad_json_capture_exits_two(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{oops", encoding="utf-8")
    assert main(["diagnose", "--capture", str(bad), "--contract", CONTRACT]) == 2


def test_unknown_command_exits_two():
    with pytest.raises(SystemExit) as exc:
        main(["explode"])
    assert exc.value.code == 2


def test_replay_dry_run_exits_zero(capsys):
    args = ["replay", "--capture", str(CAPTURES / "02_type_drift.json"), "--target", "http://localhost:9/hook",
            "--dry-run", "--header", "Authorization: Bearer test"]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "dry run (nothing sent)" in out and "'Authorization: Bearer test'" in out


def test_replay_bad_header_and_bad_target_exit_two(capsys):
    cap = str(CAPTURES / "01_healthy.json")
    assert main(["replay", "--capture", cap, "--target", "http://x/", "--dry-run", "--header", "nocolon"]) == 2
    assert main(["replay", "--capture", cap, "--target", "file:///etc/passwd", "--dry-run"]) == 2


def test_replay_unreachable_target_exits_one(capsys):
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    args = ["replay", "--capture", str(CAPTURES / "01_healthy.json"), "--target", f"http://127.0.0.1:{port}/",
            "--retries", "1", "--backoff", "0", "--timeout", "2"]
    assert main(args) == 1


def test_demo_self_check_fails_if_detection_breaks(tmp_path, monkeypatch, capsys):
    demo = tmp_path / "demo"
    shutil.copytree(DEMO_DIR, demo)
    broken = demo / "captures" / "02_type_drift.json"
    shutil.copy(demo / "captures" / "01_healthy.json", broken)
    monkeypatch.setattr("webhook_doctor.cli.DEMO_DIR", demo)
    assert main(["demo"]) == 1
    assert "self-check failed for 02_type_drift.json" in capsys.readouterr().err
