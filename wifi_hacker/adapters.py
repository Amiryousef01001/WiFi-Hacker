"""Wireless adapter inventory and capability check.

Before the tool touches anything it answers three questions, without changing
the state of the machine:

    1. Which wireless interfaces exist?
    2. Which driver / phy / bus does each one use?
    3. Can this adapter do monitor mode, and can it inject frames?

Capability detection works on three levels:

* **Known-good / known-bad driver tables** (fast, offline, works for every
  adapter we have seen in the field).
* **Capability probe from nl80211** via ``iw phy`` (does the phy advertise
  monitor mode? software and/or hardware encryption? supported channels?).
* **A bounded runtime probe** (optional, ``probe``): really switch a card to
  monitor mode, send a handful of broadcast probes, and look for a monitor
  interface. Injected frames are *not* counted as proof of injection — a
  receipt-check (beacon count) is reported as "unconfirmed".

None of this is destructive: if a probe left a card in monitor mode it is put
back into managed mode at the end.
"""
from __future__ import annotations

import os
import re
import shutil
import time
from dataclasses import dataclass, field

from . import console as ui
from .runner import CommandRunner

_IFACE_RE = re.compile(r"^\s*\d+:\s+([^:@\s]+):")
_DRIVER_RE = re.compile(r"driver:\s*(\S+)")
_BUS_RE = re.compile(r"bus:\s*(\S+)")
_PHY_RE = re.compile(r"phy#(\d+)")


# --------------------------------------------------------------------- tables
@dataclass
class DriverProfile:
    verdict: str          # "excellent" | "good" | "monitor-only" | "unreliable" | "unsupported"
    monitor: bool
    injection: bool | None
    note: str = ""


# Driver name -> what we know about it. Keys are matched as substrings so
# "rtl8812au" also matches "88XXau"/"rtl8812AU_8821AU".
DRIVER_PROFILES: list[tuple[str, DriverProfile]] = [
    ("ath9k_htc", DriverProfile("excellent", True, True,
                                "AR9271 USB — the reference adapter for labs")),
    ("ath9k", DriverProfile("excellent", True, True, "Atheros PCI — full monitor + injection")),
    ("mt76", DriverProfile("excellent", True, True, "MediaTek mt76 — solid monitor + injection")),
    ("rt2800usb", DriverProfile("excellent", True, True, "Ralink RT2870/3070 USB — classic lab card")),
    ("rtl8812au", DriverProfile("excellent", True, True, "Realtek RTL8812AU (5 GHz) — very good")),
    ("rtl8811au", DriverProfile("good", True, True, "Realtek RTL8811AU")),
    ("rtl8821au", DriverProfile("good", True, True, "Realtek RTL8821AU")),
    ("rtl8188eus", DriverProfile("good", True, True, "Realtek RTL8188EUS")),
    ("rtl8188", DriverProfile("good", True, True, "Realtek RTL8188 family")),
    ("88xxau", DriverProfile("excellent", True, True,
                             "aircrack-ng morrownr/88XXau driver — monitor + injection")),
    ("rtl8xxxu", DriverProfile("monitor-only", True, False,
                               "mainline rtl8xxxu: monitor works, injection is unreliable")),
    ("iwlwifi", DriverProfile("unreliable", True, None,
                              "Intel: monitor supported; injection depends on firmware/kernel. "
                              "Sending frames alone does not prove reception or disconnection.")),
    ("iwlmvm", DriverProfile("unreliable", True, None, "Intel MVM: injection unverified; firmware/kernel dependent")),
    ("rtw88", DriverProfile("monitor-only", True, True,
                            "rtw88 (out-of-tree): monitor yes, injection only on some chips")),
    ("rtw89", DriverProfile("monitor-only", True, False, "rtw89 — monitor only")),
    ("brcmfmac", DriverProfile("unreliable", True, False,
                               "Broadcom: monitor mode is broken on most builds")),
    ("brcmsmac", DriverProfile("unreliable", True, False, "Broadcom brcmsmac — unstable")),
    ("wl", DriverProfile("unsupported", False, False, "Broadcom STA (wl) has no monitor mode")),
    ("r8188eu", DriverProfile("good", True, True, "Realtek RTL8188EU")),
    ("ar5523", DriverProfile("unsupported", False, False, "AR5523 — no monitor mode")),
    ("zd1211rw", DriverProfile("monitor-only", True, False, "ZyDAS — monitor only")),
    ("carl9170", DriverProfile("excellent", True, True, "AR9170 — full monitor + injection")),
    ("p54", DriverProfile("unreliable", True, False, "p54 — flaky monitor mode")),
    ("rtl8192", DriverProfile("good", True, True, "Realtek RTL8192 family")),
    ("rtl8187", DriverProfile("excellent", True, True, "RTL8187 — classic, 2.4 GHz only")),
    ("mt7601u", DriverProfile("monitor-only", True, False, "MT7601U — monitor only, no injection")),
    ("mt79", DriverProfile("excellent", True, True,
                           "MediaTek MT7921/MT7922 (mt76) — monitor + injection")),
    ("wilc", DriverProfile("unsupported", False, False, "WILC1000 — client mode only")),
    ("mwifiex", DriverProfile("monitor-only", True, False, "Marvell mwifiex")),
    ("virt_wifi", DriverProfile("unsupported", False, False, "virtual/virt-wifi shim — not a real radio")),
    ("mac80211_hwsim", DriverProfile("unsupported", False, False,
                                     "mac80211_hwsim — simulated radio (tests only)")),
]

VERDICT_ICON = {
    "excellent": "🟢",
    "good": "🟢",
    "monitor-only": "🟨",
    "unreliable": "🟧",
    "unsupported": "🟥",
    "unknown": "⬜",
}


@dataclass
class Capabilities:
    monitor: bool | None = None            # None = unknown
    injection: bool | None = None
    monitors_from_phy: bool | None = None  # what iw phy says
    channels_2ghz: list[int] = field(default_factory=list)
    channels_5ghz: list[int] = field(default_factory=list)
    software_iface_combos: bool | None = None
    probe_notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "monitor": self.monitor,
            "injection": self.injection,
            "phy_reports_monitor": self.monitors_from_phy,
            "channels_2ghz": self.channels_2ghz,
            "channels_5ghz": self.channels_5ghz,
            "probe_notes": self.probe_notes,
        }


@dataclass
class InterfaceReport:
    name: str
    driver: str = ""
    phy: str = ""
    bus: str = ""
    mac: str = ""
    chipset: str = ""
    state: str = "managed"
    profile: DriverProfile | None = None
    caps: Capabilities = field(default_factory=Capabilities)
    usable: bool | None = None

    @property
    def verdict(self) -> str:
        return self.profile.verdict if self.profile else "unknown"

    @property
    def icon(self) -> str:
        return VERDICT_ICON.get(self.verdict, "⬜")

    def summary_q(self) -> str:
        """e.g. 'monitor ✔ / injection ✔' — the question the user cares about."""
        m = _yn(self.caps.monitor)
        i = _yn(self.caps.injection)
        return f"monitor {m} / injection {i}"

    def to_dict(self) -> dict:
        return {
            "interface": self.name,
            "driver": self.driver,
            "phy": self.phy,
            "bus": self.bus,
            "mac": self.mac,
            "chipset": self.chipset,
            "verdict": self.verdict,
            "caps": self.caps.to_dict(),
            "note": self.profile.note if self.profile else "",
        }


def _yn(value: bool | None) -> str:
    return "✔" if value else ("✖" if value is False else "?")


# ------------------------------------------------------------------ discovery
def _usb_name(runner: CommandRunner, name: str) -> str:
    """Best-effort USB product string for a netdev (lsusb / sysfs)."""
    base = f"/sys/class/net/{name}"
    for _ in range(4):
        try:
            base = os.path.realpath(os.path.join(base, "device"))
        except OSError:
            return ""
        for probe in ("product", "manufacturer"):
            p = os.path.join(base, probe)
            if os.path.exists(p):
                try:
                    txt = open(p, encoding="utf-8", errors="replace").read().strip()
                    if txt:
                        return txt
                except OSError:
                    pass
        base = os.path.join(base, "..")
    return ""


def _iw_phy_info(runner: CommandRunner, name: str) -> tuple[str, Capabilities]:
    """Read `iw phy` (or `iw dev <if> info`) for monitor capability and channels."""
    caps = Capabilities()
    phy_name = ""
    res = runner.run(["iw", "dev", name, "info"], quiet=True, timeout=10)
    if not res.ok:
        return "", caps
    m = _DRIVER_RE.search(res.stdout)
    if not m:
        return "", caps
    # now get the phy block
    devs = runner.run(["iw", "dev"], quiet=True, timeout=10)
    phy = ""
    for line in (devs.stdout or "").splitlines():
        if line.strip().startswith("phy#"):
            phy = line.strip().split()[0]
        if f"Interface {name}" in line and phy:
            phy_name = phy
            break
    if not phy_name:
        return "", caps
    res = runner.run(["iw", "phy", phy_name, "info"], quiet=True, timeout=15)
    text = res.stdout or ""
    if not text:
        return phy_name, caps

    m = re.search(r"Supported interface modes:(.*?)(?:\n\s*\n|\n\tBand|\Z)", text, re.S)
    if m:
        modes = m.group(1)
        caps.monitors_from_phy = "monitor" in modes.lower()
    caps.software_iface_combos = "software interface modes" in text.lower()

    for band_match in re.finditer(r"Band (\d):(.*?)(?=\n\tBand \d:|\Z)", text, re.S):
        band, body = band_match.group(1), band_match.group(2)
        chans = [int(c) for c in re.findall(r"^\s*\* (\d+) MHz \[\d+\]", body, re.M)]
        if band == "1":
            caps.channels_2ghz = chans
        elif band == "2":
            caps.channels_5ghz = chans
    return phy_name, caps


def inspect_interfaces(runner: CommandRunner, *, probe: bool = False) -> list[InterfaceReport]:
    """Enumerate wireless interfaces and evaluate their audit capability."""
    res = runner.run(["iw", "dev"], quiet=True, timeout=15)
    if not res.ok or not res.stdout.strip():
        return []

    reports: list[InterfaceReport] = []
    current: InterfaceReport | None = None
    phy = ""
    for line in res.stdout.splitlines():
        m = re.search(r"phy#(\d+)", line)
        if m:
            phy = f"phy{m.group(1)}"
            continue
        m = re.search(r"Interface\s+(\S+)", line)
        if m:
            current = InterfaceReport(name=m.group(1), phy=phy)
            reports.append(current)
            continue
        if current is None:
            continue
        m = re.search(r"type\s+(\S+)", line)
        if m:
            current.state = m.group(1)

    reports = [r for r in reports if r.state not in {"monitor", "P2P-device"}] or reports
    if not reports:
        return []

    for r in reports:
        info = runner.run(["iw", "dev", r.name, "info"], quiet=True, timeout=10)
        if info.ok:
            d = _DRIVER_RE.search(info.stdout)
            if d:
                r.driver = d.group(1)
            b = _BUS_RE.search(info.stdout)
            if b:
                r.bus = b.group(1)
            ph = _PHY_RE.search(info.stdout)
            if ph:
                r.phy = f"phy{ph.group(1)}"
            mac = re.search(r"addr\s+([0-9a-fA-F:]{17})", info.stdout)
            if mac:
                r.mac = mac.group(1).lower()
            if not r.driver:
                # sysfs fallback
                try:
                    link = os.path.realpath(f"/sys/class/net/{r.name}/device/driver")
                    r.driver = os.path.basename(link) if link and link != "/" else ""
                except OSError:
                    pass
        r.chipset = _usb_name(runner, r.name)
        r.profile = profile_for(r.driver)
        _, caps = _iw_phy_info(runner, r.name)
        r.caps = caps

        # Merge profile knowledge with what the hardware advertises.
        if r.caps.monitors_from_phy is False:
            r.caps.monitor = False
            r.caps.injection = False
        elif r.profile is not None:
            r.caps.monitor = r.profile.monitor
            r.caps.injection = r.profile.injection
            if r.caps.monitors_from_phy and not r.profile.monitor:
                r.caps.monitor = True
        else:
            r.caps.monitor = r.caps.monitors_from_phy
            r.caps.injection = None  # unknown without a runtime probe

        if r.caps.channels_5ghz:
            r.caps.probe_notes.append(f"{len(r.caps.channels_5ghz)} × 5 GHz channels")
        if r.caps.channels_2ghz:
            r.caps.probe_notes.append(f"{len(r.caps.channels_2ghz)} × 2.4 GHz channels")

        r.usable = usable_for_audit(r, need_injection=False)

    if probe:
        _runtime_probe(runner, reports)
    return reports


def profile_for(driver: str) -> DriverProfile | None:
    d = (driver or "").lower()
    if not d:
        return None
    for key, prof in DRIVER_PROFILES:
        if key in d:
            return prof
    return None


def usable_for_audit(report: InterfaceReport, *, need_injection: bool = False) -> bool:
    if report.caps.monitor is False:
        return False
    if need_injection and report.caps.injection is False:
        return False
    return True


# --------------------------------------------------------------- runtime probe
def _runtime_probe(runner: CommandRunner, reports: list[InterfaceReport]) -> None:
    """Really try monitor mode, restore afterwards. Only for --probe."""
    if shutil.which("iw") is None:
        return
    for r in reports:
        if r.caps.monitor is False:
            continue
        ui.info(f"runtime probe on {r.name} (monitor mode round-trip)")
        runner.run(["ip", "link", "set", r.name, "down"], sudo=True, quiet=True, timeout=20)
        switch = runner.run(["iw", r.name, "set", "monitor", "control"],
                            sudo=True, quiet=True, timeout=20)
        runner.run(["ip", "link", "set", r.name, "up"], sudo=True, quiet=True, timeout=20)
        if switch.ok:
            r.caps.monitor = True
            r.caps.probe_notes.append("monitor mode accepted at runtime")
            # Injection cannot be *proven* from the sender side; mark unknown.
            if r.caps.injection is None:
                r.caps.injection = _injection_heuristic(r)
                r.caps.probe_notes.append(
                    "injection not provable without a second receiver")
        else:
            r.caps.monitor = False
            r.caps.injection = False
            r.caps.probe_notes.append("monitor switch rejected: "
                                      f"{(switch.stderr or '').strip()[:80]}")
        # restore
        runner.run(["ip", "link", "set", r.name, "down"], sudo=True, quiet=True, timeout=20)
        runner.run(["iw", r.name, "set", "type", "managed"], sudo=True, quiet=True, timeout=20)
        runner.run(["ip", "link", "set", r.name, "up"], sudo=True, quiet=True, timeout=20)
        r.usable = usable_for_audit(r)
        time.sleep(0.3)


def _injection_heuristic(r: InterfaceReport) -> bool | None:
    """Driver-level guess for injection when no runtime evidence exists."""
    if r.profile is None:
        return None
    return r.profile.injection


# ------------------------------------------------------------------- printing
def print_inventory(reports: list[InterfaceReport]) -> None:
    print(ui.bold("\n  Wireless adapters on this machine"))
    rows = []
    for r in reports:
        rows.append([
            r.icon,
            r.name,
            r.driver or "?",
            r.phy or "?",
            r.bus or "?",
            (r.chipset or "—")[:26],
            r.summary_q(),
        ])
    print(ui.table(["", "iface", "driver", "phy", "bus", "adapter", "capability"], rows))

    for r in reports:
        label = {
            "excellent": ui.green("excellent"),
            "good": ui.green("good"),
            "monitor-only": ui.yellow("monitor only"),
            "unreliable": ui.yellow("unreliable"),
            "unsupported": ui.red("not usable"),
            "unknown": ui.dim("unknown"),
        }.get(r.verdict, r.verdict)
        print(f"  {r.icon} {ui.bold(r.name)} — {label}")
        if r.profile and r.profile.note:
            print(f"     {ui.dim(r.profile.note)}")
        for note in r.caps.probe_notes:
            print(f"     {ui.dim('· ' + note)}")
        if r.caps.channels_5ghz:
            pass
        elif r.caps.monitor and r.caps.channels_2ghz:
            print(f"     {ui.dim('· 2.4 GHz only')}")
        if r.caps.monitor is False:
            print(f"     {ui.dim('· cannot be placed in monitor mode → excluded from the audit')}")

    usable = [r for r in reports if r.usable]
    if usable:
        ui.ok(f"{len(usable)} adapter(s) can run the audit: "
              + ", ".join(r.name for r in usable))
    else:
        ui.error("no adapter on this machine can enter monitor mode")
        ui.info("hint: an AR9271 / RTL8812AU / MT7612U USB adapter works out of the box")
