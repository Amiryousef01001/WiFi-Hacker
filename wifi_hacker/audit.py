"""Offline password auditing (the "cracking" step).

``aircrack-ng`` is the default engine: it is in the base package set, handles
WPA/WPA2/WPA3-transition PSK, and prints the recovered key in a parser-friendly
form.  When ``hashcat`` and ``hcxpcapngtool`` are available the capture is
converted to ``.hc22000`` and hashcat is offered as a faster alternative.
"""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass

from . import console as ui
from .inspect_handshake import parse_aircrack_result
from .pcap import to_hc22000
from .runner import CommandRunner
from .wordlist import Wordlist

# Hashcat mode 22000 (WPA-PBKDF2-PMKID+EAPOL)
HASHCAT_MODE = 22000


@dataclass
class AuditResult:
    key: str | None = None
    status: str = "unknown"
    engine: str = "aircrack-ng"
    tried: int = 0
    duration: float = 0.0
    wordlist: str = ""
    notes: str = ""

    @property
    def found(self) -> bool:
        return self.key is not None and self.status == "found"

    def to_dict(self) -> dict:
        return {
            "engine": self.engine,
            "status": self.status,
            "key": self.key,
            "candidates_tried": self.tried,
            "duration_seconds": round(self.duration, 1),
            "wordlist": self.wordlist,
            "notes": self.notes,
        }


def crack_with_aircrack(
    runner: CommandRunner,
    pcap: str,
    wordlist: Wordlist,
    *,
    bssid: str | None = None,
    essid: str | None = None,
    timeout: float | None = None,
) -> AuditResult:
    argv = ["aircrack-ng", "-w", wordlist.path]
    if bssid:
        argv += ["-b", bssid]
    if essid:
        argv += ["-e", essid]
    argv.append(pcap)

    ui.info(f"aircrack-ng auditing {os.path.basename(pcap)} against "
            f"{wordlist.lines:,} candidates")
    res = runner.run(argv, timeout=timeout, quiet=False)
    out = (res.stdout or "") + "\n" + (res.stderr or "")
    log_path = os.path.join(os.path.dirname(pcap) or ".", "aircrack.log")
    try:
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(out)
    except OSError:
        log_path = ""
    key, status = parse_aircrack_result(out)

    tried = 0
    m = re.search(r"(\d[\d,]*)\s+keys tested", out)
    if m:
        tried = int(m.group(1).replace(",", ""))
    speed = re.search(r"([\d.]+\s*k/s)", out)
    if speed:
        ui.info(f"speed: {speed.group(1)}")

    notes = ""
    if status == "unknown":
        notes = (f"aircrack-ng exit code {res.returncode}; no KEY FOUND or "
                 "dictionary-exhausted verdict was produced")
        if log_path:
            notes += f"; see {os.path.basename(log_path)}"
        ui.error(f"aircrack-ng did not complete the audit — {notes}")
    if status == "found":
        ui.ok(f"password recovered: {ui.green(key or '')}")
    elif status == "not_in_wordlist":
        ui.warn("handshake is valid but the password is not in this wordlist")
    elif status == "no_handshake":
        ui.error("capture does not contain a usable handshake")

    return AuditResult(
        key=key,
        status=status,
        engine="aircrack-ng",
        tried=tried,
        duration=res.duration,
        wordlist=wordlist.path,
        notes=notes,
    )


def crack_with_hashcat(
    runner: CommandRunner,
    pcap: str,
    wordlist: Wordlist,
    out_dir: str,
    *,
    timeout: float | None = None,
) -> AuditResult:
    """Optional GPU path. Returns a result with status 'unavailable' if missing."""
    if not runner.exists("hashcat"):
        return AuditResult(status="unavailable", engine="hashcat",
                           notes="hashcat not installed")
    hc = to_hc22000(runner, pcap, out_dir)
    if not hc:
        return AuditResult(status="unavailable", engine="hashcat",
                           notes="hcxpcapngtool not installed or conversion failed")
    ui.info(f"hashcat mode {HASHCAT_MODE} on {os.path.basename(hc)}")
    outfile = os.path.join(out_dir, "hashcat.out")
    argv = [
        "hashcat", "-m", str(HASHCAT_MODE), "-a", "0",
        "--potfile-disable", "--quiet", "--status", "--status-timer", "10",
        "-o", outfile, "--outfile-format", "2", hc, wordlist.path,
    ]
    res = runner.run(argv, timeout=timeout, quiet=False)
    key = None
    if os.path.exists(outfile):
        lines = [ln.strip() for ln in open(outfile, encoding="utf-8", errors="replace")
                 if ln.strip()]
        key = lines[-1].split(":")[-1] if lines else None
    if key:
        status = "found"
    elif res.returncode == 1:  # hashcat: keyspace exhausted, no match
        status = "not_in_wordlist"
    else:
        status = "unknown"
    return AuditResult(key=key, status=status, engine="hashcat",
                       wordlist=wordlist.path, duration=res.duration,
                       notes=f"hashcat exit code {res.returncode}" if status == "unknown" else "")


def evaluate(engine: str) -> str:
    return engine


def choose_engine(runner: CommandRunner, requested: str = "auto") -> str:
    if requested in {"aircrack", "aircrack-ng"}:
        return "aircrack-ng"
    if requested == "hashcat":
        return "hashcat"
    if runner.exists("hashcat") and runner.exists("hcxpcapngtool"):
        return "hashcat"
    return "aircrack-ng"


def run(runner: CommandRunner, pcap: str, wordlist: Wordlist, out_dir: str,
        *, bssid: str | None = None, essid: str | None = None,
        engine: str = "auto", timeout: float | None = None) -> AuditResult:
    engine = choose_engine(runner, engine)
    if engine == "hashcat":
        result = crack_with_hashcat(runner, pcap, wordlist, out_dir, timeout=timeout)
        if result.status != "unavailable":
            return result
        ui.warn(f"hashcat path unusable ({result.notes}); falling back to aircrack-ng")
    return crack_with_aircrack(runner, pcap, wordlist, bssid=bssid, essid=essid,
                               timeout=timeout)
