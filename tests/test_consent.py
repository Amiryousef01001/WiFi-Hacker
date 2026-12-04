import json

from wifi_hacker import consent


def test_save_and_load_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(consent, "STATE_DIR", tmp_path)
    monkeypatch.setattr(consent, "AUTH_FILE", tmp_path / "authorization.json")
    auth = consent.Authorization(
        operator="A", target_ssid="X", purpose="course", accepted_terms=True,
        timestamp_utc="2026-12-04T00:00:00Z", hostname="h",
        fingerprint=consent.host_fingerprint(),
    )
    consent.save_authorization(auth)
    loaded = consent.load_authorization()
    assert loaded is not None and loaded.operator == "A"
    data = json.loads((tmp_path / "authorization.json").read_text())
    assert data["accepted_terms"] is True
