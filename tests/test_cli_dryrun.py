"""End-to-end smoke test: the full 7-step flow with --dry-run."""
import json
from pathlib import Path

import pytest

from wifi_hacker import consent
from wifi_hacker.__main__ import main


@pytest.fixture()
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setattr(consent, "STATE_DIR", tmp_path)
    monkeypatch.setattr(consent, "AUTH_FILE", tmp_path / "authorization.json")
    auth = consent.Authorization(
        operator="Test Operator", target_ssid=None, purpose="course",
        accepted_terms=True, timestamp_utc="2026-12-04T00:00:00Z",
        hostname="test", fingerprint=consent.host_fingerprint(),
        network_owner="myself",
    )
    consent.save_authorization(auth)
    return tmp_path


def test_dry_run_writes_report(isolated_state, tmp_path, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    out = tmp_path / "runs"
    code = main(["--ssid", "DemoNet", "--dry-run", "-y", "-o", str(out)])
    assert code == 0

    reports = list(out.glob("*/report.json"))
    assert len(reports) == 1
    data = json.loads(reports[0].read_text())
    assert data["target"]["ssid"] == "DemoNet"
    assert data["handshake"]["four_way_complete"] is True
    assert data["audit"]["engine"] == "dry-run"
    assert data["authorization"]["operator"] == "Test Operator"
    assert data["password_strength"] is not None
    assert (reports[0].parent / "report.md").exists()
    assert (reports[0].parent / "report.html").exists()


def test_dry_run_with_passphrase(isolated_state, tmp_path, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    out = tmp_path / "runs"
    code = main(["--ssid", "DemoNet", "--passphrase", "correct horse",
                 "--dry-run", "-y", "-o", str(out)])
    assert code == 0
    data = json.loads(next(out.glob("*/report.json")).read_text())
    assert data["audit"]["key"] == "correct horse"
    assert data["audit"]["status"] == "found"


def test_gen_wordlist_command(isolated_state, tmp_path, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    out = tmp_path / "wl"
    assert main(["--gen-wordlist", "MyHome", "-o", str(out)]) == 0
    text = (out / "wifi-hacker-wordlist.txt").read_text()
    assert "MyHome2024" in text
