import struct

import pytest

from wifi_hacker import pcap
from tests import pcap_builder as pb

pytest.importorskip("scapy.all")


def test_message_number_decoding():
    assert pcap.message_number(pb.eapol_key(1)) == 1
    assert pcap.message_number(pb.eapol_key(2)) == 2
    assert pcap.message_number(pb.eapol_key(3)) == 3
    assert pcap.message_number(pb.eapol_key(4)) == 4
    assert pcap.message_number(b"\x02\x03\x00\x00") is None       # too short
    assert pcap.message_number(b"\x02\x00\x00\x00" + b"\x00" * 8) is None


def test_full_handshake_is_detected(tmp_path):
    path = pb.full_handshake(str(tmp_path / "hs.cap"))
    report = pcap.inspect_pcap(path, pb.AP)
    assert report.complete is True
    assert report.eapol_messages == [1, 2, 3, 4]
    assert report.client.lower() == pb.CLIENT.lower()
    assert report.eapol_frames == 4


def test_partial_handshake_is_not_complete(tmp_path):
    path = pb.partial_handshake(str(tmp_path / "partial.cap"))
    report = pcap.inspect_pcap(path, pb.AP)
    assert report.complete is False
    assert report.eapol_messages == [1, 4]


def test_beacon_only_capture(tmp_path):
    path = pb.beacons_only(str(tmp_path / "beacons.cap"))
    report = pcap.inspect_pcap(path, pb.AP)
    assert report.complete is False
    assert report.eapol_frames == 0


def test_other_bssid_is_ignored(tmp_path):
    path = pb.full_handshake(str(tmp_path / "hs.cap"))
    report = pcap.inspect_pcap(path, "11:22:33:44:55:66")
    assert report.complete is False


def test_pmkid_is_flagged(tmp_path):
    pmkid = bytes(range(16))
    frames = [pb.eapol_packet(1, pmkid=None)]
    frame = bytearray(frames[0])
    path = str(tmp_path / "pmkid.cap")
    # rebuild message 1 with a PMKID KDE appended
    pb.write_pcap(path, [pb.eapol_packet(1, pmkid=pmkid)])
    report = pcap.inspect_pcap(path, pb.AP)
    assert report.pmkid is True


def test_missing_and_corrupt_files(tmp_path):
    assert pcap.inspect_pcap(str(tmp_path / "nope.cap")).method == "missing-file"
    bad = tmp_path / "bad.cap"
    bad.write_bytes(b"not a pcap at all")
    report = pcap.inspect_pcap(str(bad))
    assert report.complete is False
