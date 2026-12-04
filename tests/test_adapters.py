"""Adapter inventory and capability verdicts (no hardware involved)."""
from wifi_hacker import adapters


def test_known_good_drivers_are_green():
    for drv in ("ath9k_htc", "ath9k", "mt76", "rt2800usb", "rtl8812au"):
        prof = adapters.profile_for(drv)
        assert prof is not None, drv
        assert prof.verdict in {"excellent", "good"}
        assert prof.monitor and prof.injection


def test_intel_injection_is_unverified():
    prof = adapters.profile_for("iwlwifi")
    assert prof.verdict == "unreliable"
    assert prof.monitor is True
    assert prof.injection is None


def test_broadcom_sta_is_unsupported():
    prof = adapters.profile_for("wl")
    assert prof.verdict == "unsupported"
    assert prof.monitor is False


def test_virtual_radio_is_flagged():
    assert adapters.profile_for("mac80211_hwsim").verdict == "unsupported"


def test_unknown_driver_is_unknown():
    assert adapters.profile_for("some-future-driver") is None
    assert adapters.profile_for("") is None


def test_driver_matching_is_substring_based():
    # kernel modules are versioned/variant names
    assert adapters.profile_for("rtl8812au").verdict == "excellent"
    assert adapters.profile_for("88XXau").injection is True          # out-of-tree build
    assert adapters.profile_for("mt7921u").verdict == "excellent"     # mt76 family
    assert adapters.profile_for("rtl8812AU_8821AU_linux").verdict == "excellent"


def test_usable_for_audit_requires_monitor():
    report = adapters.InterfaceReport(name="wlan0")
    report.caps = adapters.Capabilities(monitor=False)
    assert adapters.usable_for_audit(report) is False
    report.caps = adapters.Capabilities(monitor=True, injection=False)
    assert adapters.usable_for_audit(report) is True
    assert adapters.usable_for_audit(report, need_injection=True) is False


def test_capability_summary_string():
    report = adapters.InterfaceReport(name="wlan0")
    report.caps = adapters.Capabilities(monitor=True, injection=False)
    assert report.summary_q() == "monitor ✔ / injection ✖"
    report.caps = adapters.Capabilities(monitor=None, injection=None)
    assert report.summary_q() == "monitor ? / injection ?"


def test_inventory_parses_fake_iw(monkeypatch):
    """End-to-end inventory with a scripted `iw`."""
    fake = FakeRunner()
    reports = adapters.inspect_interfaces(fake)
    assert [r.name for r in reports] == ["wlan0"]
    r = reports[0]
    assert r.driver == "ath9k_htc"
    assert r.caps.monitor is True
    assert r.caps.injection is True
    assert r.usable is True
    assert r.caps.channels_2ghz[:3] == [2412, 2417, 2422]


class FakeResult:
    def __init__(self, stdout, rc=0):
        self.stdout, self.returncode, self.stderr = stdout, rc, ""

    @property
    def ok(self):
        return self.returncode == 0


class FakeRunner:
    dry_run = False

    def run(self, argv, **kwargs):
        argv = list(argv)
        if argv == ["iw", "dev"]:
            return FakeResult("phy#0\n\tInterface wlan0\n\t\ttype managed\n")
        if argv[:3] == ["iw", "dev", "wlan0"]:
            return FakeResult(
                "Interface wlan0\n\tifindex 3\n\twdev 0x1\n\taddr aa:bb:cc:dd:ee:ff\n"
                "\ttype managed\n\tchannel 6 (2437 MHz), width: 20 MHz\n\t"
                "txpower 20.00 dBm\n\ttype managed\n\tdriver: ath9k_htc\n")
        if argv[:2] == ["iw", "phy"]:
            return FakeResult(
                "\tSupported interface modes:\n"
                "\t\t * IBSS\n\t\t * managed\n\t\t * monitor\n"
                "\n\tBand 1:\n\t\tCapabilities: 0x1\n"
                "\t\tFrequencies:\n"
                "\t\t\t* 2412 MHz [1]\n\t\t\t* 2417 MHz [2]\n\t\t\t* 2422 MHz [3]\n")
        return FakeResult("", rc=1)
