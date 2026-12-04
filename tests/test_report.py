from wifi_hacker.report import Report, render_markdown, write_all
from wifi_hacker.strength import assess


def build_report():
    return Report(
        authorization={"operator": "Test Person", "timestamp_utc": "2026-12-04T10:00:00Z",
                       "hostname": "lab", "fingerprint": "abc123",
                       "network_owner": "myself", "purpose": "course"},
        target={"essid": "HomeNet", "bssid": "AA:BB:CC:11:22:33", "channel": 6,
                "security": "WPA2 (PSK)", "cipher": "CCMP"},
        wordlist={"path": "/tmp/wl.txt", "candidates": 1234, "source": "generated"},
        scan=[{"essid": "HomeNet", "bssid": "AA:BB:CC:11:22:33", "channel": 6,
               "security": "WPA2 (PSK)", "signal_dbm": -42, "beacons": 100}],
        clients=[{"mac": "1C:2A:B0:00:00:01", "signal_dbm": -48, "packets": 24,
                  "uplink_bssid": "AA:BB:CC:11:22:33", "probes": ""}],
        handshake={"pcap": "capture-01.cap", "four_way_complete": True,
                   "eapol_frames": 4, "eapol_messages": [1, 2], "deauth_packets": 10},
        audit={"engine": "aircrack-ng", "status": "found", "key": "HomeNet2024",
               "candidates_tried": 1234, "duration_seconds": 3.2},
        strength=assess("HomeNet2024"),
        timeline=[{"t": 0.0, "phase": "interface", "detail": "monitor ready"},
                  {"t": 4.0, "phase": "recon", "detail": "3 APs"}],
        notes=["scan window: 25s"],
    )


def test_markdown_contains_all_sections():
    md = render_markdown(build_report())
    for needle in ["## 1. Authorization", "## 3. Reconnaissance",
                   "## 5. Handshake capture", "## 6. Offline password audit",
                   "## 7. Password strength", "## 8. Hardening",
                   "HomeNet2024", "AA:BB:CC:11:22:33"]:
        assert needle in md
    assert "Consent recorded" in md


def test_write_all_creates_three_files(tmp_path):
    paths = write_all(build_report(), str(tmp_path))
    assert len(paths) == 3
    for p in paths:
        assert (tmp_path / p.split("/")[-1]).exists()
