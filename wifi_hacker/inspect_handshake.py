"""Parsers for scanner output and capture files.

Pure functions over text/file so they can be unit-tested against fixtures
without any wireless hardware.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_BSSID = r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})"

# airodump-ng .csv — AP section
# BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher,
# Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
_AP_CSV_RE = re.compile(
    r"^\s*(?P<bssid>" + _BSSID + r")\s*,"
    r"[^,]*,[^,]*,"                                  # first seen, last seen
    r"\s*(?P<channel>\d+)\s*,"                      # channel
    r"\s*[^,]*,"                                    # speed
    r"\s*(?P<privacy>[^,]*),"                       # privacy
    r"\s*(?P<cipher>[^,]*),"                        # cipher
    r"\s*(?P<auth>[^,]*),"                          # authentication
    r"\s*(?P<power>-?\d+)\s*,"                      # power
    r"\s*(?P<beacons>\d+)\s*,"                      # beacons
    r"\s*[^,]*,"                                    # IV
    r"\s*(?P<lan>[^,]*),"                           # LAN IP
    r"\s*(?P<idlen>[^,]*),"                         # ID length
    r"(?P<essid>.*)$"                                # ESSID (may contain commas)
)

# Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
_STA_CSV_RE = re.compile(
    r"^\s*(?P<mac>" + _BSSID + r")\s*,"
    r"[^,]*,[^,]*,"                                  # first seen, last seen
    r"\s*(?P<power>-?\d+)\s*,"                      # power
    r"\s*(?P<packets>\d+)\s*,"                      # packets
    r"\s*(?P<bssid>" + _BSSID + r"|\(not associated\))\s*,?"
    r"(?P<probes>.*)$"
)

_AP_UI_RE = re.compile(
    r"^\s*(?P<bssid>" + _BSSID + r")\s+"
    r"(?P<power>-?\d+)\s+"
    r"(?P<beacons>\d+)\s+"
    r"(?P<data>\d+)\s+"
    r"(?P<rate>\d*)\s*"
    r"(?P<channel>\d+)\s+"
    r"(?P<mb>\S*)\s+"
    r"(?P<enc>\S+)\s+"
    r"(?P<cipher>\S+)\s+"
    r"(?P<auth>\S+)\s+"
    r"(?P<essid>.*?)\s*$"
)

_STA_UI_RE = re.compile(
    r"^\s*(?P<bssid>" + _BSSID + r")\s+"
    r"(?P<mac>" + _BSSID + r")\s+"
    r"(?P<power>-?\d+)\s+"
    r"(?P<rate>\S+)\s+"
    r"(?P<lost>\d+)\s+"
    r"(?P<frames>\d+)"
)

_ENCRYPTION_TAGS = {
    "WPA": "WPA2/WPA (PSK)",
    "WPA2": "WPA2 (PSK)",
    "WPA3": "WPA3 (SAE)",
    "WPA2WPA3": "WPA2/WPA3 mixed",
    "WPA2WPA3SAE": "WPA2/WPA3-SAE",
    "WEP": "WEP (deprecated)",
    "OPN": "Open (no encryption)",
    "": "Open (no encryption)",
}


@dataclass
class AccessPoint:
    bssid: str
    channel: int
    privacy: str = ""
    cipher: str = ""
    auth: str = ""
    power: int = 0
    beacons: int = 0
    data: int = 0
    per: str = ""
    essid: str = ""
    hidden: bool = False

    @property
    def _text(self) -> str:
        return f"{self.privacy} {self.auth}".upper().replace(" ", "")

    @property
    def security(self) -> str:
        """Human-friendly label built from Privacy + Authentication columns."""
        t = self._text
        if "SAE" in t or "WPA3" in t:
            return "WPA2/WPA3 mixed" if "WPA2" in t else "WPA3 (SAE)"
        if "WPA2" in t:
            return "WPA2 (PSK)"
        if "WPA" in t:
            return "WPA (PSK)"
        if "WEP" in t:
            return "WEP (deprecated)"
        if t in {"", "OPN", "OPEN", "NONE"} or "OPN" in t:
            return "Open (no encryption)"
        return self.privacy or self.auth or "unknown"

    @property
    def is_wpa2(self) -> bool:
        return "WPA" in self._text

    @property
    def is_open(self) -> bool:
        t = self._text
        return t in {"", "OPN", "OPEN", "NONE"} or "OPN" in t

    def to_dict(self) -> dict:
        return {
            "bssid": self.bssid.upper(),
            "essid": self.essid,
            "channel": self.channel,
            "security": self.security,
            "auth": self.auth,
            "cipher": self.cipher,
            "signal_dbm": self.power,
            "beacons": self.beacons,
            "data": self.data,
            "hidden": self.hidden,
        }


@dataclass
class Station:
    bssid: str
    power: int = 0
    packets: int = 0
    probes: str = ""
    uplink: str = ""

    def to_dict(self) -> dict:
        return {"mac": self.bssid.upper(), "signal_dbm": self.power,
                "packets": self.packets, "probes": self.probes.strip(),
                "uplink_bssid": self.uplink}

    @property
    def is_broadcast(self) -> bool:
        return self.bssid.upper() == "FF:FF:FF:FF:FF:FF"


@dataclass
class ScanSnapshot:
    access_points: list[AccessPoint] = field(default_factory=list)
    stations: list[Station] = field(default_factory=list)

    def merge(self, newer: "ScanSnapshot") -> None:
        """Retain observed devices when a live CSV rewrite is partial/empty."""
        aps = {ap.bssid.upper(): ap for ap in self.access_points}
        aps.update({ap.bssid.upper(): ap for ap in newer.access_points})
        stations = {sta.bssid.upper(): sta for sta in self.stations}
        stations.update({sta.bssid.upper(): sta for sta in newer.stations})
        self.access_points = list(aps.values())
        self.stations = list(stations.values())

    def find_ap(self, ssid: str | None = None, bssid: str | None = None) -> AccessPoint | None:
        for ap in self.access_points:
            if bssid and ap.bssid.upper() == bssid.upper():
                return ap
            if ssid and ap.essid == ssid:
                return ap
        return None

    def clients_of(self, bssid: str) -> list[Station]:
        b = bssid.upper()
        return [s for s in self.stations
                if s.uplink.upper() == b and not s.is_broadcast]


# --------------------------------------------------------------- CSV parsing
def parse_airodump_csv(text: str) -> ScanSnapshot:
    """Parse an airodump-ng .csv file into a snapshot."""
    snap = ScanSnapshot()
    section = "ap"
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped:
            continue  # airodump-ng uses blank lines as section separators
        upper = stripped.upper()
        if upper.startswith("STATION MAC"):
            section = "station"
            continue
        if upper.startswith("BSSID"):
            section = "ap"
            continue
        if section == "ap":
            m = _AP_CSV_RE.match(raw)
            if m:
                essid = m.group("essid").split(",")[0].strip()
                hidden = (not essid) or m.group("idlen").strip() == "0"
                snap.access_points.append(AccessPoint(
                    bssid=m.group("bssid").upper(),
                    channel=int(m.group("channel")),
                    privacy=m.group("privacy").strip(),
                    cipher=m.group("cipher").strip(),
                    auth=m.group("auth").strip(),
                    power=int(m.group("power")),
                    beacons=int(m.group("beacons")),
                    essid=essid,
                    hidden=hidden,
                ))
        else:
            m = _STA_CSV_RE.match(raw)
            if m:
                up = m.group("bssid")
                snap.stations.append(Station(
                    bssid=m.group("mac").upper(),
                    power=int(m.group("power")),
                    packets=int(m.group("packets")),
                    probes=m.group("probes"),
                    uplink="" if up.startswith("(") else up.upper(),
                ))
    return snap


# ---------------------------------------------------------- stdout UI parsing
def parse_airodump_ui(text: str) -> ScanSnapshot:
    """Parse airodump-ng's live stdout (frames separated by \\r) as a fallback."""
    snap = ScanSnapshot()
    section = "ap"
    for raw in re.split(r"[\r\n]+", text):
        line = raw.rstrip()
        if not line.strip():
            continue
        low = line.lower()
        if low.lstrip().startswith("bssid") and "station" in low:
            section = "station"
            continue
        if low.lstrip().startswith("bssid") and "pwr" in low:
            section = "ap"
            continue
        if section == "ap":
            m = _AP_UI_RE.match(line)
            if m:
                essid = m.group("essid").strip()
                snap.access_points.append(AccessPoint(
                    bssid=m.group("bssid").upper(),
                    channel=int(m.group("channel")),
                    privacy=m.group("enc"),
                    cipher=m.group("cipher"),
                    auth=m.group("auth"),
                    power=int(m.group("power")),
                    beacons=int(m.group("beacons")),
                    data=int(m.group("data")),
                    essid=essid,
                    hidden=essid in {"", "<length: 0>"},
                ))
        else:
            m = _STA_UI_RE.match(line)
            if m:
                snap.stations.append(Station(
                    bssid=m.group("mac").upper(),
                    power=int(m.group("power")),
                    packets=int(m.group("frames")),
                    uplink=m.group("bssid").upper(),
                ))
    return snap


_HANDSHAKE_RE = re.compile(r"WPA handshake:\s*" + _BSSID, re.IGNORECASE)


def parse_handshake_header(text: str) -> set[str]:
    """BSSIDs airodump-ng reported a handshake for in its status header."""
    return {m.group(1).upper() for m in _HANDSHAKE_RE.finditer(text)}


def parse_aireplay_deauth(text: str) -> int:
    """How many deauth packets aireplay-ng reported sending."""
    total = 0
    for m in re.finditer(r"(\d+)\s+packets? transmitted", text):
        total = max(total, int(m.group(1)))
    return total


def parse_aircrack_result(text: str) -> tuple[str | None, str]:
    """Return (key, status) from ``aircrack-ng`` output."""
    m = re.search(r"KEY FOUND!\s*\[\s*(.*?)\s*\]", text)
    if m:
        return m.group(1), "found"
    if "No valid WPA handshake" in text or "No valid WPA handshakes" in text:
        return None, "no_handshake"
    if "Passphrase not in dictionary" in text:
        return None, "not_in_wordlist"
    if "not found" in text.lower():
        return None, "not_in_wordlist"
    return None, "unknown"
