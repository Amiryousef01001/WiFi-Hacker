"""Wordlist management.

Three sources, in order of preference:

1. ``--wordlist PATH``             — use exactly this file.
2. installed system wordlists      — rockyou (from the ``wordlists``/``seclists``
                                     package) or a user copy, if present.
3. generated dictionary            — built locally from the network's SSID, the
                                     operator name and common Wi-Fi password
                                     patterns (dates, seasons, phone/ISP formats).

The generator is deliberately conservative on size so the audit finishes in a
course-lab time budget: ~50k–500k candidates depending on the target.
"""
from __future__ import annotations

import itertools
import os
import string
import sys
from dataclasses import dataclass
from pathlib import Path

from . import console as ui
from .runner import CommandRunner

SYSTEM_WORDLISTS = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/rockyou.txt.gz",
    "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz",
    "/usr/share/wordlists/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz",
    "/usr/share/dict/words",
]

_SEASONS = ["Spring", "Summer", "Autumn", "Fall", "Winter",
            "spring", "summer", "autumn", "fall", "winter"]
_SUFFIXES = ["", "!", "!!", "1", "12", "123", "1234", "12345", "2023", "2024",
             "2025", "2026", "@123", "#1", "01", "786"]
_PREFIXES = ["", "my", "the", "home", "wifi", "WiFi"]
_ISP_PATTERNS = [
    "SB{}", "ZXHN{}", "TP-LINK_{}", "Tenda_{}", "MERCURY_{}",
    "TP-Link_{}", "Archer_{}", "HUAWEI-{}",
]


@dataclass
class Wordlist:
    path: str
    source: str
    lines: int = 0

    def to_dict(self) -> dict:
        return {"path": self.path, "source": self.source, "candidates": self.lines}

    def describe(self) -> str:
        return f"{self.source} · {self.lines:,} candidates · {self.path}"


def validate(path: str) -> tuple[bool, str, int]:
    """Check that *path* looks like a usable newline-separated wordlist.

    Returns (ok, message, candidate_count). Only the first 2000 lines are read,
    so a 130 MB rockyou file is validated instantly.
    """
    if not os.path.exists(path):
        return False, "file does not exist", 0
    if os.path.isdir(path):
        return False, "that is a directory, not a file", 0
    if not os.access(path, os.R_OK):
        return False, "file is not readable (check permissions)", 0
    if path.endswith((".gz", ".tar.gz", ".zip", ".7z")):
        return False, "compressed file — decompress it first (e.g. gunzip)", 0

    sample, nonempty, charset = [], 0, set()
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= 2000:
                    break
                token = line.strip()
                if not token:
                    continue
                nonempty += 1
                sample.append(token)
                charset.update(token[:20])
    except OSError as exc:
        return False, f"cannot read file: {exc}", 0

    if nonempty == 0:
        return False, "file is empty", 0
    if nonempty < len(sample) * 0.6:
        return False, "too many blank lines — is this really a wordlist?", 0
    if len(charset) < 4:
        return False, "content does not look like passwords (binary file?)", 0
    if max(len(s) for s in sample) > 4096:
        return False, "lines are far too long — wrong file type?", 0

    return True, f"looks good (sample: {', '.join(sample[:3])}…)", _count_lines(path)


def prompt_for_wordlist(*, default: str | None = None) -> str:
    """Ask the operator for a wordlist path, validating it before accepting."""
    print(ui.bold("\n  Step 1 — Wordlist for the offline password audit"))
    print(ui.dim("  Enter the path to a wordlist (one candidate per line), "
                 "or type 'gen' to build one from the SSID later."))
    sys_wl = find_system_wordlist()
    if sys_wl:
        ui.info(f"found installed wordlist: {sys_wl}")
    suggested = default or sys_wl or ""
    if suggested:
        ui.info(f"press Enter to use: {suggested}")

    while True:
        try:
            raw = input(f"  {ui.cyan('?')} wordlist path: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            raise SystemExit(ui.red("✖ cancelled at the wordlist step"))
        if not raw:
            if suggested:
                ok, msg, count = validate(suggested)
                if ok:
                    ui.ok(f"{suggested} — {msg} ({count:,} candidates)")
                    return suggested
                ui.warn(f"{suggested} is not usable: {msg}")
                continue
            ui.warn("no path given and nothing installed — type 'gen'")
            continue
        if raw.lower() in {"gen", "generate", "auto", "0"}:
            ui.info("a targeted wordlist will be generated from the target SSID")
            return "__generate__"
        # File managers often paste a single shell-quoted path.
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
            raw = raw[1:-1]
        raw = os.path.expanduser(raw)
        ok, msg, count = validate(raw)
        if ok:
            ui.ok(f"{raw} — {msg} ({count:,} candidates)")
            return raw
        ui.warn(f"{raw}: {msg}")
        if count == 0 and msg.startswith("compressed"):
            guess = raw.rsplit(".gz", 1)[0]
            if os.path.exists(guess):
                ui.info(f"decompressed copy present: {guess}")


def _count_lines(path: str) -> int:
    if not os.path.exists(path):
        return 0
    try:
        n = 0
        with open(path, "rb") as fh:
            for _ in fh:
                n += 1
        return n
    except OSError:
        return 0


def find_system_wordlist() -> str | None:
    for path in SYSTEM_WORDLISTS:
        if os.path.exists(path) and os.path.isfile(path):
            return path
    return None


def choose(runner: CommandRunner, *, explicit: str | None, interactive: bool,
           default: str | None = None) -> str | None:
    """Step 1 of the flow: settle on a wordlist source before touching the radio.

    Returns a path, the sentinel ``"__generate__"``, or None in non-interactive
    mode with nothing available (the caller then generates from the SSID).
    """
    if explicit:
        ok, msg, count = validate(explicit)
        if not ok:
            raise SystemExit(ui.red(f"✖ wordlist {explicit}: {msg}"))
        ui.ok(f"wordlist: {explicit} ({count:,} candidates)")
        return explicit
    if not interactive:
        sys_wl = find_system_wordlist()
        if sys_wl:
            ui.ok(f"wordlist: {sys_wl} ({_count_lines(sys_wl):,} candidates)")
            return sys_wl
        return "__generate__"
    scope = [p for p in SYSTEM_WORDLISTS if os.path.exists(p)]
    if scope and default is None:
        default = scope[0]
    return prompt_for_wordlist(default=default)


def resolve(runner: CommandRunner, *, explicit: str | None, ssid: str | None,
            out_dir: str, max_lines: int = 400_000,
            numeric_ranges: bool = True) -> Wordlist:
    """Pick or build the wordlist to audit with."""
    if explicit and explicit != "__generate__":
        ok, msg, count = validate(explicit)
        if not ok:
            raise SystemExit(ui.red(f"✖ wordlist {explicit}: {msg}"))
        wl = Wordlist(explicit, "user-supplied", count)
        ui.ok(f"using supplied wordlist: {explicit} ({wl.lines:,} candidates)")
        return wl

    sys_wl = find_system_wordlist()
    if sys_wl:
        if sys_wl.endswith(".gz") or sys_wl.endswith(".tar.gz"):
            decompressed = _maybe_decompress(runner, sys_wl, out_dir)
            if decompressed:
                sys_wl = decompressed
        wl = Wordlist(sys_wl, "system (rockyou/seclists)", _count_lines(sys_wl))
        ui.ok(f"using installed wordlist: {sys_wl} ({wl.lines:,} candidates)")
        return wl

    ui.info("no rockyou/seclists found — generating a targeted wordlist")
    path = generate(out_dir, ssid=ssid, max_lines=max_lines,
                    numeric_ranges=numeric_ranges)
    wl = Wordlist(path, "generated (WiFi-Hacker)", _count_lines(path))
    ui.ok(f"generated {wl.lines:,} candidates → {path}")
    return wl


def _maybe_decompress(runner: CommandRunner, path: str, out_dir: str) -> str | None:
    """Decompress a gz/tar.gz wordlist into out_dir (once)."""
    target = os.path.join(out_dir, "rockyou.txt")
    if os.path.exists(target) and os.path.getsize(target) > 0:
        return target
    os.makedirs(out_dir, exist_ok=True)
    if path.endswith(".gz") and not path.endswith(".tar.gz"):
        res = runner.run(["gunzip", "-c", path], quiet=True, timeout=600)
        if res.ok and res.stdout:
            Path(target).write_text(res.stdout, encoding="utf-8", errors="replace")
            return target
        return None
    res = runner.run(["tar", "-xzf", path, "-C", out_dir], quiet=True, timeout=600)
    if res.ok:
        for root, _dirs, files in os.walk(out_dir):
            for f in files:
                if f.startswith("rockyou") and f.endswith(".txt"):
                    return os.path.join(root, f)
    return None


# ---------------------------------------------------------------- generation
def generate(out_dir: str, *, ssid: str | None = None, max_lines: int = 400_000,
             numeric_ranges: bool = True, extra_names: list[str] | None = None) -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "wifi-hacker-wordlist.txt")
    seen: set[str] = set()
    lines: list[str] = []

    def add(candidate: str) -> None:
        candidate = candidate.strip()
        if not candidate or len(candidate) < 8 or len(candidate) > 63:
            return  # WPA2 PSK is 8..63 chars
        if candidate in seen:
            return
        seen.add(candidate)
        lines.append(candidate)

    # 1) SSID-derived candidates: the most common home-router pattern.
    if ssid:
        base_variants = {ssid, ssid.lower(), ssid.upper(), ssid.capitalize(),
                         ssid.replace(" ", ""), ssid.replace("-", ""),
                         ssid.replace("_", ""), ssid.replace(" ", "") + "wifi"}
        common_words = ["admin", "password", "wifi", "internet", "home",
                        "guest", "welcome", "changeme", "letmein", "default"]
        for base in base_variants:
            for suffix in _SUFFIXES:
                add(base + suffix)
            for prefix in _PREFIXES:
                add(prefix + base)
                for suffix in ("", "1", "123", "!", "2024", "2025"):
                    add(prefix + base + suffix)
            for word in common_words:
                add(base + word)
                add(word + base)
        # SSID + 4-digit year/month/day combos
        for y in ("2020", "2021", "2022", "2023", "2024", "2025", "2026"):
            add(ssid + y)
            add(ssid.lower() + y)
        for season in _SEASONS:
            add(season + ssid)
            add(ssid + season)
            for y in ("2024", "2025", "2026"):
                add(season + y)
                add(ssid + season + y)

    # 2) Operator-provided names / words.
    for name in extra_names or []:
        base = name.strip()
        if not base:
            continue
        variants = {base, base.lower(), base.capitalize()}
        for v in variants:
            for suffix in _SUFFIXES:
                add(v + suffix)
            for year in ("1990", "1995", "2000", "2024", "2025"):
                add(v + year)
                add(v + "@" + year)
            add(v + "@123")

    # 3) Common Wi-Fi password skeletons.
    for word in ["password", "Password", "P@ssw0rd", "qwerty", "letmein",
                 "welcome", "admin", "admin123", "root", "internet",
                 "wireless", "wifipass", "wifipassword", "homewifi",
                 "guestwifi", "mywifi", "default", "changeme", "1234567890"]:
        add(word)
        for suffix in _SUFFIXES:
            add(word + suffix)

    # 4) ISP default modem formats (common on home installs).
    for pattern in _ISP_PATTERNS:
        for digits in itertools.islice(_digits(4), 0, 2000):
            add(pattern.format(digits))

    # 5) Numeric / date style passwords (WPA2 minimum is 8 digits).
    if numeric_ranges:
        for start, length in ((10000000, 8), (100000000, 9)):
            for n in range(start, start + 60_000):
                add(str(n))
        for year in range(1970, 2027):
            for tail in ("0101", "1234", "0102", "0203", "1111", "0000"):
                add(f"{year}{tail}")
        for month in range(1, 13):
            for day in ("01", "02", "10", "11", "15", "20", "25"):
                for year in ("2020", "2021", "2022", "2023", "2024", "2025"):
                    add(f"{day}{month:02d}{year}")
                    add(f"{year}{month:02d}{day}")

    # 6) Small mixed-case brute skeleton for short SSIDs (8 chars from a tiny alphabet).
    if ssid and len(ssid) <= 4:
        for combo in itertools.product(string.ascii_lowercase + string.digits,
                                       repeat=2):
            add(ssid + "".join(combo))
            if len(lines) > max_lines:
                break

    with open(path, "w", encoding="utf-8") as fh:
        for line in lines[:max_lines]:
            fh.write(line + "\n")
    return path


def _digits(length: int):
    for n in range(0, 10 ** length):
        yield str(n).zfill(length)


def preview(wordlist: Wordlist, n: int = 8) -> None:
    try:
        with open(wordlist.path, encoding="utf-8", errors="replace") as fh:
            sample = [next(fh).rstrip("\n") for _ in range(n)]
    except (OSError, StopIteration):
        return
    ui.info(f"first candidates: {', '.join(sample)}")
