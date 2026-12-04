"""Wireless interface management: find the card, enable monitor mode, restore.

We prefer plain ``iw``/``ip`` (predictable, no surprise process killing) and
fall back to ``airmon-ng`` when the driver needs it.  The original interface
state is remembered so ``restore()`` always puts the system back the way it was.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass

from . import console as ui
from .runner import CommandError, CommandRunner

_IFACE_RE = re.compile(r"^\s*\d+:\s+([^:@\s]+):")
_PHY_RE = re.compile(r"phy#(\d+)")


@dataclass
class WirelessInterface:
    name: str
    phy: str = ""
    driver: str = ""
    mode: str = ""          # managed / monitor / ...
    chipset: str = ""
    monitor_name: str = ""
    monitor_mode: bool = False

    def describe(self) -> str:
        bits = [self.name]
        if self.driver:
            bits.append(f"driver={self.driver}")
        if self.mode:
            bits.append(f"mode={self.mode}")
        if self.chipset:
            bits.append(f"chipset={self.chipset}")
        return " ".join(bits)


def list_interfaces(runner: CommandRunner) -> list[WirelessInterface]:
    """Physical wireless interfaces (no monitor/p2p virtual devices)."""
    res = runner.run(["iw", "dev"], quiet=True, timeout=15)
    if not res.ok:
        return []
    ifaces: list[WirelessInterface] = []
    current: WirelessInterface | None = None
    for line in res.stdout.splitlines():
        m = re.search(r"Interface\s+(\S+)", line)
        if m:
            current = WirelessInterface(name=m.group(1))
            ifaces.append(current)
            continue
        if current is None:
            continue
        m = re.search(r"type\s+(\S+)", line)
        if m:
            current.mode = m.group(1)
    # Drop monitor/p2p virtual interfaces when a physical one exists.
    physical = [i for i in ifaces if i.mode not in {"monitor", "P2P-device"}]
    return physical or ifaces


def driver_of(runner: CommandRunner, iface: str) -> str:
    res = runner.run(["iw", "dev", iface, "info"], quiet=True, timeout=10)
    if not res.ok:
        return ""
    m = re.search(r"driver:\s*(\S+)", res.stdout)
    return m.group(1) if m else ""


def _interface_exists(runner: CommandRunner, name: str) -> bool:
    return runner.run(["iw", "dev", name, "info"], quiet=True, timeout=10).ok


def enable_monitor(runner: CommandRunner, iface: WirelessInterface,
                   prefer_airmon: bool = True) -> WirelessInterface:
    """Put *iface* into monitor mode and return the monitor interface."""
    if runner.dry_run:
        iface.monitor_name = iface.name
        iface.monitor_mode = True
        ui.warn(f"dry-run: pretending {iface.name} is in monitor mode")
        return iface
    existing = _find_monitor(runner)
    if existing:
        ui.info(f"reusing existing monitor interface {ui.cyan(existing)}")
        iface.monitor_name = existing
        iface.monitor_mode = True
        return iface

    if not runner.exists("iw"):
        raise SystemExit(ui.red("✖ iw is required for monitor mode"))

    driver = driver_of(runner, iface.name)
    iface.driver = driver
    ui.info(f"preparing {iface.name} (driver={driver or 'unknown'})")

    # Bring the link down, ask the card for monitor mode, bring it back up.
    with ui.Spinner(f"switching {iface.name} to monitor mode"):
        runner.run(["ip", "link", "set", iface.name, "down"], sudo=True, quiet=True, timeout=20)
        res = runner.run(["iw", iface.name, "set", "monitor", "control"], sudo=True,
                         quiet=True, timeout=20)
        if not res.ok:
            ui.warn("driver rejected direct monitor mode; trying airmon-ng")
            if not _airmon_start(runner, iface):
                raise RuntimeError(
                    f"could not enable monitor mode on {iface.name}\n"
                    f"  {res.stderr.strip()}\n"
                    "  try: sudo airmon-ng check kill   (then rerun, avoid NetworkManager)"
                )
        else:
            runner.run(["ip", "link", "set", iface.name, "up"], sudo=True, quiet=True, timeout=20)

    monitor = _find_monitor(runner)
    if not monitor:
        raise RuntimeError("monitor mode did not produce a monitor interface")
    iface.monitor_name = monitor
    iface.monitor_mode = True
    ui.ok(f"monitor interface ready: {ui.cyan(monitor)}")
    return iface


def _find_monitor(runner: CommandRunner) -> str:
    res = runner.run(["iw", "dev"], quiet=True, timeout=15)
    if not res.ok:
        return ""
    names = re.findall(r"Interface\s+(\S+)", res.stdout)
    for name in names:
        info = runner.run(["iw", "dev", name, "info"], quiet=True, timeout=10)
        if re.search(r"type\s+monitor", info.stdout or ""):
            return name
    return ""


def _airmon_start(runner: CommandRunner, iface: WirelessInterface) -> bool:
    res = runner.run(["airmon-ng", "start", iface.name], sudo=True, quiet=True, timeout=60)
    if not res.ok:
        return False
    time.sleep(1.5)
    return bool(_find_monitor(runner))


def disable_monitor(runner: CommandRunner, monitor: str, original: str = "") -> None:
    """Restore managed mode. Never raises: best effort cleanup."""
    if not monitor:
        return
    ui.info(f"restoring managed mode on {original or monitor}")
    runner.run(["ip", "link", "set", monitor, "down"], sudo=True, quiet=True, timeout=20)
    if original:
        runner.run(["airmon-ng", "stop", monitor], sudo=True, quiet=True, timeout=60)
        runner.run(["ip", "link", "set", original, "down"], sudo=True, quiet=True, timeout=20)
        runner.run(["iw", original, "set", "type", "managed"], sudo=True, quiet=True, timeout=20)
        runner.run(["ip", "link", "set", original, "up"], sudo=True, quiet=True, timeout=20)
    else:
        runner.run(["iw", monitor, "set", "type", "managed"], sudo=True, quiet=True, timeout=20)
        runner.run(["ip", "link", "set", monitor, "up"], sudo=True, quiet=True, timeout=20)


def set_channel(runner: CommandRunner, monitor: str, channel: int) -> bool:
    res = runner.run(["iw", "dev", monitor, "set", "channel", str(channel)],
                     sudo=True, quiet=True, timeout=20)
    return res.ok


def check_kill(runner: CommandRunner) -> None:
    """Suspend NetworkManager/wpa_supplicant which fight monitor mode."""
    with ui.Spinner("stopping services that interfere with monitor mode"):
        runner.run(["airmon-ng", "check", "kill"], sudo=True, quiet=True, timeout=60)
