"""PCAP / handshake inspection and conversion.

Primary check: parse the capture with scapy and count EAPOL key frames per
BSSID → client pair.  A usable 4-way handshake needs at least the AP's message
1 and the client's message 2 (or messages 2 and 3).  Fallbacks: a built-in
raw-byte pcap reader (no scapy needed), then ``hcxpcapngtool`` as an
external second opinion.

EAPOL-Key layout (IEEE 802.11i), offsets from the start of the EAPOL frame:

    0  version (1)   1  type (1)   2  length (2, big endian)
    4  descriptor type (1)
    5  key information (2, big endian)
    7  key length (2)   9  replay counter (8)   17 nonce (32)
    49 IV (16)   65 RSC (8)   73 ID (8)   81 MIC (16)   97 key data length (2)

The key-information bits used for the message number:

    0x0080  Key ACK         0x0100  Key MIC
    0x0200  Secure          0x2000  Encrypted Key Data
"""
from __future__ import annotations

import os
import re
import struct
from dataclasses import dataclass, field

from .runner import CommandRunner

KEY_ACK = 0x0080
KEY_MIC = 0x0100
KEY_SECURE = 0x0200
KEY_ENCRYPTED = 0x2000
PMKID_KDE = bytes.fromhex("dd14000fac04")


@dataclass
class HandshakeReport:
    bssid: str
    client: str = ""
    eapol_frames: int = 0
    complete: bool = False
    pmkid: bool = False
    method: str = "scapy"
    eapol_messages: list[int] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "bssid": self.bssid,
            "client": self.client,
            "eapol_frames": self.eapol_frames,
            "four_way_complete": self.complete,
            "pmkid_present": self.pmkid,
            "detected_by": self.method,
            "eapol_messages": self.eapol_messages,
        }


def _norm(mac: str) -> str:
    return re.sub(r"[^0-9a-f]", "", mac.lower())


def _same(a: str, b: str) -> bool:
    return bool(a) and bool(b) and _norm(a) == _norm(b)


def message_number(raw: bytes) -> int | None:
    """Return 1..4 for an EAPOL-Key frame, or None if it is not a 4-way message."""
    if len(raw) < 7 or raw[1] != 0x03:
        return None
    # EAPOL-Key multi-octet fields are network byte order (big endian): a real
    # message-1 key_info 0x008A is on the wire as the bytes 00 8a.
    key_info = struct.unpack(">H", raw[5:7])[0]
    ack = bool(key_info & KEY_ACK)
    mic = bool(key_info & KEY_MIC)
    enc = bool(key_info & KEY_ENCRYPTED)
    secure = bool(key_info & KEY_SECURE)
    if ack and not mic:
        return 1
    # Message 3 has both ACK and MIC; it may or may not carry encrypted key data.
    if ack and mic:
        return 3
    if mic and secure:
        return 4
    if mic:
        return 2
    return None


def has_pmkid(raw: bytes) -> bool:
    return PMKID_KDE in raw


def inspect_bytes(frames: list[tuple[str, str, bytes]], bssid: str | None = None) -> HandshakeReport:
    """Inspect (addr1, addr2, eapol_bytes) tuples — the hardware-free core."""
    per_client: dict[str, dict] = {}
    pmkid = False
    for addr1, addr2, raw in frames:
        msg = message_number(raw)
        if msg is None:
            continue
        # The AP is whichever of the two addresses matches the target BSSID.
        ap_addr, client = None, None
        if bssid:
            if _same(addr2, bssid):
                ap_addr, client = addr2, addr1
            elif _same(addr1, bssid):
                ap_addr, client = addr1, addr2
            else:
                continue
        else:
            ap_addr, client = addr2, addr1
        if has_pmkid(raw):
            pmkid = True
        entry = per_client.setdefault(_norm(client), {
            "client": client, "messages": set(), "frames": 0})
        entry["frames"] += 1
        entry["messages"].add(msg)

    if not per_client:
        return HandshakeReport(bssid=(bssid or "").upper(), complete=False, pmkid=pmkid)

    best = max(per_client.values(), key=lambda e: (len(e["messages"]), e["frames"]))
    msgs = sorted(best["messages"])
    return HandshakeReport(
        bssid=(bssid or "").upper(),
        client=best["client"],
        eapol_frames=sum(e["frames"] for e in per_client.values()),
        complete=is_complete(msgs),
        pmkid=pmkid,
        method="scapy",
        eapol_messages=msgs,
    )


def is_complete(messages: list[int]) -> bool:
    """A crackable handshake needs (M1 and M2) or (M2 and M3)."""
    s = set(messages)
    return {1, 2} <= s or {2, 3} <= s


def inspect_pcap(path: str, bssid: str | None = None) -> HandshakeReport:
    """Inspect a .cap/.pcap file using scapy."""
    if not os.path.exists(path):
        return HandshakeReport(bssid=bssid or "", complete=False, method="missing-file")

    try:
        from scapy.all import Dot11, EAPOL, rdpcap
    except ImportError:
        return HandshakeReport(bssid=bssid or "", method="scapy-missing")

    try:
        packets = rdpcap(path)
    except Exception as exc:  # corrupt / truncated capture
        return HandshakeReport(bssid=bssid or "", complete=False,
                               method=f"unreadable ({exc.__class__.__name__})")

    frames: list[tuple[str, str, bytes]] = []
    for pkt in packets:
        try:
            if not pkt.haslayer(Dot11):
                continue
            dot11 = pkt[Dot11]
            raw = extract_eapol(pkt)
        except Exception:
            continue
        if raw is None:
            continue
        frames.append((dot11.addr1 or "", dot11.addr2 or "", raw))
    return inspect_bytes(frames, bssid)


def extract_eapol(pkt) -> bytes | None:
    """Pull the EAPOL frame out of a parsed packet.

    Scapy recognises EAPOL directly on Ethernet, but on 802.11 it often stops at
    ``LLC / Raw``; in that case look for the SNAP ethertype 0x888e by hand.
    """
    try:
        from scapy.all import Dot11, EAPOL, Raw
    except ImportError:  # pragma: no cover
        return None
    try:
        if pkt.haslayer(EAPOL):
            return bytes(pkt[EAPOL])
    except Exception:
        pass
    try:
        dot11 = pkt[Dot11]
    except Exception:
        return None
    payload = bytes(dot11.payload)
    idx = payload.find(b"\x88\x8e")
    if idx >= 0:
        return payload[idx + 2:]
    if pkt.haslayer(Raw):
        raw = bytes(pkt[Raw])
        idx = raw.find(b"\x88\x8e")
        if idx >= 0:
            return raw[idx + 2:]
    return None


# ------------------------------------------------- pure-python pcap fallback
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<",   # little endian
    b"\xa1\xb2\xc3\xd4": ">",   # big endian
    b"\x4d\x3c\xb2\xa1": "<",   # nanosecond-resolution classic pcap
    b"\xa1\xb2\x3c\x4d": ">",
}


def read_eapol_frames(path: str) -> list[tuple[str, str, bytes]]:
    """Read raw 802.11 frames from a pcap without scapy.

    Supports linktype 127 (radiotap), 105 (802.11) and 1 (Ethernet — EAPOL over
    wired 802.1X, useful for lab captures).
    """
    frames: list[tuple[str, str, bytes]] = []
    try:
        with open(path, "rb") as fh:
            blob = fh.read()
    except OSError:
        return frames
    if len(blob) < 24:
        return frames
    endian = _PCAP_MAGICS.get(blob[:4])
    if not endian:
        return frames
    linktype = struct.unpack(endian + "I", blob[20:24])[0]
    if linktype not in (1, 105, 127):
        return frames
    offset = 24
    while offset + 16 <= len(blob):
        incl_len = struct.unpack(endian + "I", blob[offset + 8:offset + 12])[0]
        offset += 16
        if incl_len == 0 or offset + incl_len > len(blob):
            break
        frame = blob[offset:offset + incl_len]
        offset += incl_len

        if linktype == 1:  # Ethernet
            if len(frame) >= 14 and frame[12:14] == b"\x88\x8e":
                mac = lambda b: ":".join(f"{x:02x}" for x in b)
                frames.append((mac(frame[0:6]), mac(frame[6:12]), frame[14:]))
            continue

        if linktype == 127:  # radiotap: length is the 3rd little-endian u16
            if len(frame) < 8:
                continue
            rt_len = struct.unpack("<H", frame[2:4])[0]
            if rt_len < 8 or rt_len > len(frame):
                continue
            frame = frame[rt_len:]
        if len(frame) < 24:
            continue
        fc = struct.unpack("<H", frame[0:2])[0]
        ftype = (fc >> 2) & 0x3
        subtype = (fc >> 4) & 0xF
        to_ds = bool(fc & 0x0100)
        from_ds = bool(fc & 0x0200)
        if ftype != 2:  # not a data frame
            continue
        header_len = 24 + (6 if (to_ds and from_ds) else 0)
        if subtype & 0x8:  # QoS data subtypes carry a 2-byte QoS control field
            header_len += 2
            if fc & 0x8000:  # Order bit: HT control follows QoS control
                header_len += 4
        if len(frame) < header_len + 8:
            continue
        addr1 = ":".join(f"{x:02x}" for x in frame[4:10])
        addr2 = ":".join(f"{x:02x}" for x in frame[10:16])
        body = frame[header_len:]
        idx = body.find(b"\x88\x8e")
        if idx >= 0:
            frames.append((addr1, addr2, body[idx + 2:]))
    return frames


def hcx_has_handshake(runner: CommandRunner, path: str, bssid: str | None = None) -> bool:
    """Check for a target-matched WPA*02 EAPOL record exported by hcxtools.

    PMKID-only records must not be labelled a four-way handshake.
    """
    if not runner.exists("hcxpcapngtool"):
        return False
    import tempfile
    fd, out = tempfile.mkstemp(suffix=".hc22000")
    os.close(fd)
    try:
        res = runner.run(["hcxpcapngtool", "-i", path, "-o", out],
                         quiet=True, timeout=120)
        if not res.ok:
            return False
        with open(out, encoding="ascii", errors="replace") as fh:
            for line in fh:
                fields = line.strip().split("*")
                # WPA*02 is EAPOL; WPA*01 is PMKID, not a four-way handshake.
                if (len(fields) >= 9 and fields[:2] == ["WPA", "02"]
                        and (not bssid or fields[3].lower() == _norm(bssid))):
                    return True
        return False
    finally:
        try:
            os.unlink(out)
        except OSError:
            pass


def detect(runner: CommandRunner, path: str, bssid: str | None = None) -> HandshakeReport:
    report = inspect_pcap(path, bssid)
    if report.method == "missing-file":
        return report
    if report.complete or report.pmkid:
        return report
    # scapy found no complete handshake — try the raw-byte reader, which does
    # not depend on scapy's 802.11/EAPOL dissection or re-serialisation.
    frames = read_eapol_frames(path)
    if frames:
        alt = inspect_bytes(frames, bssid)
        if alt.complete or alt.pmkid:
            alt.method = "builtin-parser"
            return alt
        if alt.eapol_frames > report.eapol_frames:
            alt.method = "builtin-parser"
            report = alt
    # External check as a safety net (only when EAPOL traffic was
    # actually seen, so we do not spawn a process on every poll of an empty file).
    if report.eapol_frames and hcx_has_handshake(runner, path, bssid):
        report.complete = True
        report.method = f"{report.method}+hcxpcapngtool"
    return report


def to_hc22000(runner: CommandRunner, pcap: str, out_dir: str) -> str | None:
    """Convert a pcap to hashcat's .hc22000 format (needs hcxtools)."""
    if not runner.exists("hcxpcapngtool"):
        return None
    base = os.path.splitext(os.path.basename(pcap))[0]
    out = os.path.join(out_dir, base + ".hc22000")
    res = runner.run(["hcxpcapngtool", "-o", out, "-i", pcap], quiet=True, timeout=180)
    if res.ok and os.path.exists(out) and os.path.getsize(out) > 0:
        return out
    return None
