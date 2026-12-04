from wifi_hacker.strength import assess


def test_weak_digit_only_password():
    s = assess("12345678")
    assert s.score <= 1
    assert any("Digits only" in f for f in s.findings)


def test_ssid_style_password_flagged():
    s = assess("HomeNet2024")
    assert s.score <= 2
    assert any("year" in f for f in s.findings)


def test_strong_passphrase():
    s = assess("vX7$kLm2!qPz9#Wr")
    assert s.score >= 3
    assert s.recommendations


def test_missing_password_is_unknown():
    s = assess(None)
    assert s.label.startswith("unknown")
    assert s.recommendations
