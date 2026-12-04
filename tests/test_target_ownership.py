"""Ownership is confirmed per network, bound to BSSID and this host."""
import pytest

from wifi_hacker import consent


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setattr(consent, "STATE_DIR", tmp_path)
    monkeypatch.setattr(consent, "AUTH_FILE", tmp_path / "authorization.json")
    monkeypatch.setattr(consent, "TARGETS_FILE", tmp_path / "authorized_targets.json")
    return tmp_path


def _answers(monkeypatch, answers):
    it = iter(answers)
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(it))


def test_new_network_is_asked_and_recorded(state, monkeypatch):
    _answers(monkeypatch, ["y", "myself", "Sheibani"])
    grant = consent.confirm_target("30:a2:20:4c:98:6a", "Sheibani", "am", interactive=True)
    assert grant["bssid"] == "30:A2:20:4C:98:6A"
    assert consent.find_target_grant("30:A2:20:4C:98:6A") is not None


def test_confirmed_network_is_not_asked_again(state, monkeypatch):
    _answers(monkeypatch, ["y", "myself", "Sheibani"])
    consent.confirm_target("30:A2:20:4C:98:6A", "Sheibani", "am", interactive=True)
    # no further input available: a second prompt would raise StopIteration
    grant = consent.confirm_target("30:A2:20:4C:98:6A", "Sheibani", "am", interactive=True)
    assert grant["owner"] == "myself"


def test_other_network_is_asked_again(state, monkeypatch):
    _answers(monkeypatch, ["y", "myself", "Sheibani"])
    consent.confirm_target("30:A2:20:4C:98:6A", "Sheibani", "am", interactive=True)
    _answers(monkeypatch, ["n"])
    with pytest.raises(SystemExit):
        consent.confirm_target("64:D9:54:A0:18:F8", "Narges", "am", interactive=True)


def test_wrong_name_is_refused(state, monkeypatch):
    _answers(monkeypatch, ["y", "myself", "Other"])
    with pytest.raises(SystemExit):
        consent.confirm_target("30:A2:20:4C:98:6A", "Sheibani", "am", interactive=True)
    assert consent.find_target_grant("30:A2:20:4C:98:6A") is None


def test_non_interactive_refuses_unconfirmed_network(state):
    with pytest.raises(SystemExit):
        consent.confirm_target("30:A2:20:4C:98:6A", "Sheibani", "am", interactive=False)


def test_startup_record_is_not_bound_to_a_network(state, monkeypatch):
    auth = consent.Authorization(
        operator="am", target_ssid=None, purpose="x", accepted_terms=True,
        fingerprint=consent.host_fingerprint(), timestamp_utc="2026-12-04T00:00:00Z")
    consent.save_authorization(auth)
    got = consent.ensure_authorization("Narges")
    assert got.target_ssid is None
