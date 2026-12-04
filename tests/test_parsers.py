from pathlib import Path

from wifi_hacker.inspect_handshake import (parse_airodump_csv, parse_airodump_ui,
                                           parse_aireplay_deauth,
                                           parse_aircrack_result,
                                           parse_handshake_header)

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_csv_access_points():
    snap = parse_airodump_csv((FIXTURES / "scan.csv").read_text())
    assert len(snap.access_points) == 4
    home = snap.find_ap(ssid="HomeNet")
    assert home is not None
    assert home.bssid == "AA:BB:CC:11:22:33"
    assert home.channel == 6
    assert home.power == -42
    assert home.beacons == 142
    assert home.security == "WPA2 (PSK)"
    assert home.is_wpa2


def test_parse_csv_hidden_and_open():
    snap = parse_airodump_csv((FIXTURES / "scan.csv").read_text())
    office = snap.find_ap(bssid="AA:BB:CC:44:55:66")
    assert office is not None and office.hidden and office.is_wpa2
    cafe = snap.find_ap(ssid="CafeWiFi")
    assert cafe is not None and cafe.is_open


def test_parse_csv_stations():
    snap = parse_airodump_csv((FIXTURES / "scan.csv").read_text())
    clients = snap.clients_of("AA:BB:CC:11:22:33")
    assert [c.bssid for c in clients] == ["1C:2A:B0:00:00:01", "1C:2A:B0:00:00:02"]
    broadcast = [s for s in snap.stations if s.is_broadcast]
    assert broadcast and broadcast[0].probes.strip().startswith("probe")


def test_parse_ui_output():
    snap = parse_airodump_ui((FIXTURES / "airodump_ui.txt").read_text())
    assert len(snap.access_points) == 2
    assert snap.access_points[0].essid == "HomeNet"
    assert snap.access_points[1].channel == 11
    assert len(snap.stations) == 1


def test_handshake_header_and_deauth_counts():
    text = (FIXTURES / "airodump_ui.txt").read_text()
    assert parse_handshake_header(text) == {"AA:BB:CC:11:22:33"}
    assert parse_aireplay_deauth("Sending 64 directed DeAuth. Sent 64 packets transmitted") == 64


def test_aircrack_result_parsing():
    assert parse_aircrack_result(
        "KEY FOUND! [ hunter2hunter2 ]\n") == ("hunter2hunter2", "found")
    assert parse_aircrack_result("Passphrase not in dictionary")[1] == "not_in_wordlist"
    assert parse_aircrack_result("No valid WPA handshakes found")[1] == "no_handshake"


def test_scan_merge_preserves_devices_during_partial_rewrite():
    from wifi_hacker.inspect_handshake import ScanSnapshot, AccessPoint
    snap = parse_airodump_csv((FIXTURES / "scan.csv").read_text())
    snap.merge(ScanSnapshot())
    assert len(snap.access_points) == 4
    updated = AccessPoint(bssid="AA:BB:CC:11:22:33", channel=11, essid="HomeNet")
    snap.merge(ScanSnapshot(access_points=[updated]))
    assert len(snap.access_points) == 4
    assert snap.find_ap(ssid="HomeNet").channel == 11
