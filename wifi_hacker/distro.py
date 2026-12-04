"""Distribution detection and package-manager mapping.

CachyOS is Arch-based and ships a *patched aircrack-ng* (`aircrack-ng/cachyos`)
plus the usual Arch packages. We detect the family and produce the right
install command instead of hard-coding one distro.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass
class Distro:
    id: str = "unknown"
    like: list[str] = field(default_factory=list)
    pretty_name: str = "Unknown Linux"
    is_cachyos: bool = False

    @property
    def family(self) -> str:
        ids = {self.id, *self.like}
        if ids & {"arch", "cachyos", "endeavouros", "manjaro", "garuda"}:
            return "arch"
        if ids & {"debian", "ubuntu", "kali", "parrot", "linuxmint", "pop"}:
            return "debian"
        if ids & {"fedora", "rhel", "centos", "nobara"}:
            return "fedora"
        if ids & {"opensuse", "opensuse-tumbleweed", "suse"}:
            return "suse"
        return "unknown"

    @property
    def pkg_manager(self) -> str:
        return {
            "arch": "pacman",
            "debian": "apt",
            "fedora": "dnf",
            "suse": "zypper",
        }.get(self.family, "")


def detect() -> Distro:
    path = "/etc/os-release"
    data: dict[str, str] = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if "=" not in line:
                    continue
                k, v = line.rstrip("\n").split("=", 1)
                data[k.strip()] = v.strip().strip('"')
    d = Distro(
        id=data.get("ID", "unknown").lower(),
        like=[x.strip().lower() for x in data.get("ID_LIKE", "").split() if x.strip()],
        pretty_name=data.get("PRETTY_NAME", "Unknown Linux"),
        is_cachyos=data.get("ID", "").lower() == "cachyos",
    )
    return d


def install_hint(distro: Distro) -> str:
    pkg = {
        "arch": "aircrack-ng iw wireless_tools hashcat hcxtools hcxdumptool wireshark-qt kismet net-tools python-pip",
        "debian": "aircrack-ng iw wireless-tools hashcat hcxtools hcxdumptool wireshark kismet net-tools python3-pip",
        "fedora": "aircrack-ng iw wireless-tools hashcat hcxtools hcxdumptool wireshark kismet net-tools python3-pip",
        "suse": "aircrack-ng iw wireless-tools hashcat hcxtools hcxdumptool wireshark kismet net-tools python3-pip",
    }.get(distro.family, "aircrack-ng hashcat hcxtools hcxdumptool iw")
    manager = distro.pkg_manager or "<pkg-manager>"
    flag = "-S" if manager == "pacman" else "install"
    return f"sudo {manager} {flag} {pkg}"
