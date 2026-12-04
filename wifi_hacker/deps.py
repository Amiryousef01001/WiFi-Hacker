"""Prerequisite installer.

Everything here is *idempotent*: re-running the installer only touches what is
missing.  System packages go through the distro package manager (with sudo,
which the user approves on the terminal); Python packages go through pip.
"""
from __future__ import annotations

import shutil
import sys
from dataclasses import dataclass

from . import console as ui
from .distro import Distro, detect, install_hint
from .runner import CommandRunner


@dataclass
class Requirement:
    binary: str
    package: dict[str, str]  # family -> package name
    purpose: str
    required: bool = True


# Package names per distro family. `None` means "already in the base system".
REQUIREMENTS: list[Requirement] = [
    Requirement("iw", {"arch": "iw", "debian": "iw", "fedora": "iw", "suse": "iw"},
                "wireless interface control"),
    Requirement("airmon-ng", {"arch": "aircrack-ng", "debian": "aircrack-ng",
                              "fedora": "aircrack-ng", "suse": "aircrack-ng"},
                "monitor mode + deauth (aircrack-ng suite)"),
    Requirement("airodump-ng", {"arch": "aircrack-ng", "debian": "aircrack-ng",
                                "fedora": "aircrack-ng", "suse": "aircrack-ng"},
                "scan / handshake capture"),
    Requirement("aireplay-ng", {"arch": "aircrack-ng", "debian": "aircrack-ng",
                                "fedora": "aircrack-ng", "suse": "aircrack-ng"},
                "client discovery + deauthentication"),
    Requirement("aircrack-ng", {"arch": "aircrack-ng", "debian": "aircrack-ng",
                                "fedora": "aircrack-ng", "suse": "aircrack-ng"},
                "offline WPA2 password audit"),
    Requirement("hashcat", {"arch": "hashcat", "debian": "hashcat",
                            "fedora": "hashcat", "suse": "hashcat"},
                "GPU/CPU accelerated audit (optional accelerator)", required=False),
    Requirement("hcxpcapngtool", {"arch": "hcxtools", "debian": "hcxtools",
                                  "fedora": "hcxtools", "suse": "hcxtools"},
                "convert .cap to hashcat .hc22000", required=False),
    Requirement("iw", {"arch": "iw", "debian": "iw", "fedora": "iw", "suse": "iw"},
                "regulatory/channel info"),
]

PYTHON_PACKAGES: list[tuple[str, str]] = [
    ("scapy", "packet analysis / handshake inspection"),
    ("rich", "pretty terminal output (optional)"),
]


def summarize(distro: Distro, runner: CommandRunner) -> tuple[list[Requirement], list[Requirement]]:
    missing = [r for r in REQUIREMENTS if not runner.exists(r.binary)]
    present = [r for r in REQUIREMENTS if runner.exists(r.binary)]
    return present, missing


def install(distro: Distro, runner: CommandRunner, *, assume_yes: bool = False) -> int:
    """Install missing prerequisites. Returns 0 on success, 1 on failure."""
    print(ui.bold("\nDetected system"))
    ui.kv("distribution", distro.pretty_name)
    ui.kv("family", distro.family)
    ui.kv("package manager", distro.pkg_manager or "unknown")
    if distro.is_cachyos:
        ui.ok("CachyOS confirmed — using the CachyOS aircrack-ng/iw packages")

    present, missing = summarize(distro, runner)
    print(ui.bold("\nAlready installed"))
    if present:
        for r in present:
            ui.ok(f"{r.binary:<16} {ui.dim(r.purpose)}")
    else:
        ui.warn("nothing found yet")

    if not missing:
        ui.ok("all prerequisites satisfied")
        return 0

    print(ui.bold("\nMissing"))
    packages: list[str] = []
    for r in missing:
        pkg = r.package.get(distro.family)
        tag = "" if r.required else ui.dim(" (optional)")
        ui.warn(f"{r.binary:<16} {ui.dim(r.purpose)}{tag}  → {ui.cyan(pkg or '?')}")
        if pkg and pkg not in packages:
            packages.append(pkg)

    if not distro.pkg_manager:
        ui.error("unknown package manager; install manually:")
        print("  " + ui.cyan(install_hint(distro)))
        return 1

    if not assume_yes:
        try:
            answer = input(f"\n  {ui.cyan('?')} Install {len(packages)} package(s) with "
                           f"{distro.pkg_manager}? {ui.dim('[Y/n]')} ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = "n"
        if answer not in {"", "y", "yes"}:
            ui.warn("skipped system packages; run with --install-deps when ready")
            return 1

    cmd = {
        "arch": ["pacman", "-S", "--needed", "--noconfirm", *packages],
        "debian": ["apt-get", "install", "-y", *packages],
        "fedora": ["dnf", "install", "-y", *packages],
        "suse": ["zypper", "--non-interactive", "install", *packages],
    }[distro.family]

    print()
    ui.info(f"installing: {' '.join(packages)}")
    result = runner.run(cmd, sudo=True, timeout=None, quiet=True)
    if not result.ok:
        ui.error("package installation failed")
        if result.stderr:
            print(ui.dim(result.stderr[-1500:]))
        print("  try: " + ui.cyan(install_hint(distro)))
        return 1
    ui.ok("system packages installed")

    install_python_packages(runner)
    return 0


def install_python_packages(runner: CommandRunner) -> None:
    if runner.dry_run:
        ui.warn("dry-run: pip install skipped")
        return
    for module, purpose in PYTHON_PACKAGES:
        try:
            __import__(module)
            ui.ok(f"python:{module:<10} already present {ui.dim(purpose)}")
            continue
        except ImportError:
            pass
        ui.info(f"installing python:{module} ({purpose})")
        runner.run([sys.executable, "-m", "pip", "install", "--user", "--quiet", module],
                   timeout=None, quiet=True)
    ui.ok("python dependencies ready")


def check_all(runner: CommandRunner) -> bool:
    """Non-interactive availability check used by the main flow."""
    missing = [r.binary for r in REQUIREMENTS if r.required and not runner.exists(r.binary)]
    if missing:
        ui.error("missing: " + ", ".join(sorted(set(missing))))
        print("  " + ui.cyan("python -m wifi_hacker --install-deps"))
        return False
    return True


def is_root() -> bool:
    if not hasattr(__import__("os"), "geteuid"):
        return False
    return __import__("os").geteuid() == 0


def has_sudo() -> bool:
    return shutil.which("sudo") is not None
