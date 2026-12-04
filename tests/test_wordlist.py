import os

from wifi_hacker.wordlist import generate


def test_generated_wordlist_has_ssid_variants(tmp_path):
    path = generate(str(tmp_path), ssid="HomeNet", max_lines=5000,
                    numeric_ranges=False)
    lines = open(path, encoding="utf-8").read().splitlines()
    assert len(lines) > 20
    assert len(lines) == len(set(lines)), "no duplicates"
    assert all(8 <= len(x) <= 63 for x in lines), "WPA2 PSK length bounds"
    # "HomeNet" alone is 7 chars, below the WPA2 PSK minimum, so only >=8 survive.
    assert "HomeNet!" in lines
    assert "HomeNet1234" in lines
    assert "HomeNet2024" in lines


def test_generated_wordlist_respects_max_lines(tmp_path):
    path = generate(str(tmp_path), ssid="Net", max_lines=50, numeric_ranges=True)
    lines = open(path, encoding="utf-8").read().splitlines()
    assert len(lines) <= 50
