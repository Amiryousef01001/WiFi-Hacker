"""An incomplete audit must never be reported as a wordlist miss."""
from wifi_hacker.inspect_handshake import parse_aircrack_result
from wifi_hacker.strength import assess
from wifi_hacker.report import Report, render_markdown  # noqa: F401 (import check)


def test_unrecognised_aircrack_output_is_unknown_not_missing():
    key, status = parse_aircrack_result(
        "Opening capture...\nReading packets, please wait...\n")
    assert key is None
    assert status == "unknown"


def test_unrelated_not_found_text_does_not_mean_wordlist_miss():
    assert parse_aircrack_result("BSSID not found in capture")[1] == "unknown"


def test_unknown_status_gives_no_strength_claim():
    s = assess(None, "unknown")
    assert "did not complete" in s.findings[0]
    assert "not contain" not in s.findings[0]


def test_wordlist_miss_text_only_for_real_miss():
    s = assess(None, "not_in_wordlist")
    assert "did not contain" in s.findings[0]
