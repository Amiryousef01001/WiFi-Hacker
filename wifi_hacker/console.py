"""Tiny terminal helper: colors, a spinner and a step printer.

Kept dependency-free on purpose so the tool runs on a bare CachyOS install
before the optional Python packages are installed.
"""
from __future__ import annotations

import os
import sys
import threading
import time
from typing import Iterable

# Basic ANSI colors. Set NO_COLOR=1 (or pipe the output) to disable.
_USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


def bold(t: str) -> str:
    return _c("1", t)


def dim(t: str) -> str:
    return _c("2", t)


def red(t: str) -> str:
    return _c("31;1", t)


def green(t: str) -> str:
    return _c("32;1", t)


def yellow(t: str) -> str:
    return _c("33;1", t)


def blue(t: str) -> str:
    return _c("34;1", t)


def cyan(t: str) -> str:
    return _c("36;1", t)


def magenta(t: str) -> str:
    return _c("35;1", t)


_STEP = 0
_TOTAL = 9


def reset_steps(total: int = 9) -> None:
    global _STEP, _TOTAL
    _STEP = 0
    _TOTAL = total


def step(title: str) -> None:
    """Print a numbered phase header: [3/9] Entering monitor mode."""
    global _STEP
    _STEP += 1
    print(f"\n{blue(f'[{_STEP}/{_TOTAL}]')} {bold(title)}")
    print(dim("─" * min(72, max(20, len(title) + 16))))


def info(msg: str) -> None:
    print(f"  {cyan('•')} {msg}")


def ok(msg: str) -> None:
    print(f"  {green('✔')} {msg}")


def warn(msg: str) -> None:
    print(f"  {yellow('!')} {msg}")


def error(msg: str) -> None:
    print(f"  {red('✖')} {msg}", file=sys.stderr)


def kv(key: str, value: object) -> None:
    print(f"  {dim(key + ':'):<24} {value}")


class Spinner:
    """Context manager that animates a spinner while a command runs."""

    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, message: str):
        self.message = message
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.enabled = sys.stdout.isatty()

    def __enter__(self) -> "Spinner":
        if self.enabled:
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        return self

    def _spin(self) -> None:
        i = 0
        while not self._stop.wait(0.08):
            frame = self.FRAMES[i % len(self.FRAMES)]
            sys.stdout.write(f"\r  {cyan(frame)} {self.message} ")
            sys.stdout.flush()
            i += 1

    def __exit__(self, exc_type, exc, tb) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1)
        if self.enabled:
            sys.stdout.write("\r" + " " * (len(self.message) + 8) + "\r")
            sys.stdout.flush()
        if exc_type is None:
            ok(self.message)
        else:
            error(self.message)


def progress_line(text: str) -> None:
    """Overwrite the current line (used while polling for a handshake)."""
    if sys.stdout.isatty():
        sys.stdout.write("\r" + text.ljust(78))
        sys.stdout.flush()
    else:
        print(text, flush=True)


def table(headers: Iterable[str], rows: Iterable[Iterable[object]]) -> str:
    """Render a simple aligned table for the terminal."""
    headers = [str(h) for h in headers]
    rows = [[str(c) for c in r] for r in rows]
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    line = "  ".join(h.ljust(w) for h, w in zip(headers, widths))
    out = [bold(line), dim("─" * len(line))]
    for row in rows:
        out.append("  ".join(c.ljust(w) for c, w in zip(row, widths)))
    return "\n".join(out)


def bar(value: float, width: int = 22, filled: str = "█", empty: str = "░") -> str:
    value = max(0.0, min(1.0, value))
    n = round(value * width)
    return filled * n + empty * (width - n)


def sleep_with_countdown(seconds: int, label: str) -> None:
    """Show a live countdown; used for timed runs."""
    for remaining in range(seconds, 0, -1):
        progress_line(f"  {cyan('⏳')} {label} — {remaining:>3}s left")
        time.sleep(1)
    progress_line(f"  {green('✔')} {label} — done")
