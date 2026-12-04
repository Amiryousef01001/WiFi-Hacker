"""Helpers that build synthetic 802.11 capture files for the test suite.

No hardware and no scapy needed to *write* the file — only to read it back.
Layout per packet: radiotap (8 bytes) + 802.11 data header (24 bytes) +
LLC/SNAP (8 bytes) + EAPOL-Key.
"""
from __future__ import annotations

import struct

AP = "AA:BB:CC:11:22:33"
CLIENT = "1C:2A:B0:00:00:01"

# Standard WPA2 key-information values for messages 1-4 (AP->STA / STA->AP).
KEY_INFO = {1: 0x008A, 2: 0x010A, 3: 0x13CA, 4: 0x030A}


def _mac(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", ""))


def eapol_key(message: int, pmkid: bytes | None = None) -> bytes:
    """Serialize an EAPOL-Key frame for 4-way message *message*."""
    key_info = KEY_INFO[message]
    key_data = b""
    if pmkid:
        key_data = PMKID_KDE + pmkid
    body = struct.pack("<BH", 2, key_info)           # descriptor type, key info
    body += struct.pack("<H", 16)                    # key length
    body += b"\x00" * 8                              # replay counter
    body += bytes(range(32))                         # nonce
    body += b"\x00" * 16                             # IV
    body += b"\x00" * 8                              # RSC
    body += b"\x00" * 8                              # ID
    body += b"\x00" * 16                             # MIC
    body += struct.pack("<H", len(key_data))         # key data length
    body += key_data
    return struct.pack("<BBH", 2, 3, len(body)) + body


def _dot11(addr1: str, addr2: str, addr3: str) -> bytes:
    # frame control: data frame, ToDS=0 FromDS=0, protected=0
    return struct.pack("<HH", 0x0008, 0x0000) + _mac(addr1) + _mac(addr2) + _mac(addr3) \
        + struct.pack("<H", 0x0010) + b"\x00" * 8


def _llc_snap() -> bytes:
    return b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"


def eapol_packet(message: int, ap: str = AP, client: str = CLIENT,
                 pmkid: bytes | None = None) -> bytes:
    """One complete radiotap frame carrying EAPOL message *message*."""
    if message in (1, 3):        # AP -> client
        addr1, addr2 = client, ap
    else:                        # client -> AP
        addr1, addr2 = ap, client
    radiotap = struct.pack("<BBHI", 0, 0, 8, 0)
    return radiotap + _dot11(addr1, addr2, ap) + _llc_snap() + eapol_key(message, pmkid)


PMKID_KDE = bytes.fromhex("dd14000fac04")


def write_pcap(path: str, frames: list[bytes]) -> str:
    """Write raw 802.11 frames to a classic pcap file (linktype 127 = radiotap)."""
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
        for i, frame in enumerate(frames):
            fh.write(struct.pack("<IIII", 1_700_000_000 + i, 0, len(frame), len(frame)))
            fh.write(frame)
    return path


def full_handshake(path: str, ap: str = AP, client: str = CLIENT) -> str:
    return write_pcap(path, [eapol_packet(m, ap, client) for m in (1, 2, 3, 4)])


def partial_handshake(path: str, ap: str = AP, client: str = CLIENT) -> str:
    return write_pcap(path, [eapol_packet(1, ap, client), eapol_packet(4, ap, client)])


def beacons_only(path: str, ap: str = AP) -> str:
    radiotap = struct.pack("<BBHI", 0, 0, 8, 0)
    mgmt = struct.pack("<HH", 0x0080, 0) + _mac("ff:ff:ff:ff:ff:ff") + _mac(ap) + _mac(ap)
    mgmt += b"\x00" * 12 + struct.pack("<H", 0x0000) + b"\x00" * 2
    return write_pcap(path, [radiotap + mgmt])
