"""Monitor backend ordering and actual interface discovery."""
from wifi_hacker import interface
from wifi_hacker.runner import Result


class Runner:
    dry_run = False

    def __init__(self, airmon_works=True):
        self.commands = []
        self.monitor = ""
        self.airmon_works = airmon_works

    def exists(self, binary):
        return True

    def run(self, argv, **kwargs):
        self.commands.append(argv)
        if argv == ["iw", "dev"]:
            name = self.monitor or "wlan0"
            return Result(argv, 0, f"phy#0\n Interface {name}\n")
        if argv[:2] == ["airmon-ng", "start"]:
            if self.airmon_works:
                self.monitor = "wlan0mon"
            return Result(argv, 0 if self.airmon_works else 1)
        if argv == ["iw", "wlan0", "set", "monitor", "control"]:
            self.monitor = "wlan0"
        if argv[-1] == "info":
            return Result(argv, 0, "type monitor" if self.monitor else "type managed")
        return Result(argv, 0)


def test_default_prefers_airmon_and_uses_discovered_name(monkeypatch):
    monkeypatch.setattr(interface.time, "sleep", lambda _: None)
    runner = Runner()
    iface = interface.WirelessInterface("wlan0", phy="phy0", driver="iwlwifi")
    interface.enable_monitor(runner, iface)
    assert iface.monitor_name == "wlan0mon"
    assert ["airmon-ng", "start", "wlan0"] in runner.commands
    assert ["iw", "wlan0", "set", "monitor", "control"] not in runner.commands


def test_failed_airmon_falls_back_to_iw(monkeypatch):
    monkeypatch.setattr(interface.time, "sleep", lambda _: None)
    runner = Runner(airmon_works=False)
    iface = interface.WirelessInterface("wlan0", phy="phy0", driver="iwlwifi")
    interface.enable_monitor(runner, iface)
    assert iface.monitor_name == "wlan0"
    assert ["iw", "wlan0", "set", "monitor", "control"] in runner.commands


def test_explicit_direct_backend_skips_airmon(monkeypatch):
    monkeypatch.setattr(interface.time, "sleep", lambda _: None)
    runner = Runner()
    iface = interface.WirelessInterface("wlan0", phy="phy0", driver="iwlwifi")
    interface.enable_monitor(runner, iface, prefer_airmon=False)
    assert ["airmon-ng", "start", "wlan0"] not in runner.commands
    assert iface.monitor_name == "wlan0"
