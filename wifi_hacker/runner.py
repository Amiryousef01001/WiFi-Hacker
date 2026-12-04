"""One choke point for every external command the tool runs.

Nothing else in the codebase calls ``subprocess`` directly.  That keeps the
tool auditable ("what commands can this thing run?") and makes ``--dry-run``
and unit testing trivial.
"""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Iterable, Sequence

from . import console as ui


class CommandError(RuntimeError):
    """A command failed and the caller asked us to care about it."""

    def __init__(self, result: "Result"):
        self.result = result
        super().__init__(
            f"command failed ({result.returncode}): {result.pretty()}\n"
            f"{result.stderr.strip() or result.stdout.strip()}"
        )


@dataclass
class Result:
    argv: list[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    duration: float = 0.0

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def pretty(self) -> str:
        return " ".join(shlex.quote(a) for a in self.argv)


@dataclass
class CommandRunner:
    """Runs commands, optionally without touching the real system."""

    dry_run: bool = False
    verbose: bool = True
    history: list[Result] = field(default_factory=list)

    # ------------------------------------------------------------------ utils
    @staticmethod
    def which(binary: str) -> str | None:
        return shutil.which(binary)

    def exists(self, binary: str) -> bool:
        return self.which(binary) is not None

    def _log(self, argv: Sequence[str]) -> None:
        if self.verbose:
            print(f"  {ui.dim('$')} {ui.dim(' '.join(shlex.quote(a) for a in argv))}")

    # -------------------------------------------------------------------- run
    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = 120,
        check: bool = False,
        sudo: bool = False,
        quiet: bool = False,
        env: dict[str, str] | None = None,
    ) -> Result:
        argv = [str(a) for a in argv]
        if sudo:
            argv = ["sudo", *argv]

        if self.dry_run:
            if not quiet:
                self._log(argv)
                ui.warn("dry-run: command not executed")
            res = Result(argv, 0, "", "dry-run")
            self.history.append(res)
            return res

        if not quiet:
            self._log(argv)

        started = time.monotonic()
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                env={**os.environ, **(env or {})},
            )
            res = Result(
                argv,
                proc.returncode,
                proc.stdout or "",
                proc.stderr or "",
                time.monotonic() - started,
            )
        except FileNotFoundError as exc:
            res = Result(argv, 127, "", str(exc), time.monotonic() - started)
        except subprocess.TimeoutExpired:
            res = Result(argv, 124, "", f"timed out after {timeout}s",
                         time.monotonic() - started)

        self.history.append(res)
        if check and not res.ok:
            raise CommandError(res)
        return res

    # ------------------------------------------------------------------ popen
    def popen(
        self,
        argv: Sequence[str],
        *,
        log_path: str | None = None,
        sudo: bool = False,
    ) -> subprocess.Popen:
        """Start a long-running process (airodump-ng, hashcat) in its own group."""
        argv = [str(a) for a in argv]
        if sudo:
            argv = ["sudo", *argv]
        self._log(argv)
        if self.dry_run:
            ui.warn("dry-run: process not started")
            # A dry-run process that does nothing but stays alive.
            return subprocess.Popen(["sleep", "600"])

        out = open(log_path, "a", encoding="utf-8") if log_path else subprocess.DEVNULL
        try:
            return subprocess.Popen(
                argv,
                stdout=out,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                text=True,
            )
        finally:
            if log_path and out is not subprocess.DEVNULL:
                out.close()  # child keeps its own fd open

    @staticmethod
    def terminate(proc: subprocess.Popen, grace: float = 3.0) -> None:
        if proc.poll() is not None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                pass

    # ------------------------------------------------------------------- misc
    def require(self, binaries: Iterable[str], hint: str = "") -> None:
        missing = [b for b in binaries if not self.exists(b)]
        if missing:
            msg = f"missing required program(s): {', '.join(missing)}"
            if hint:
                msg += f"\n  {hint}"
            raise SystemExit(ui.red("✖ ") + msg + "\n  "
                             + ui.dim("run `python -m wifi_hacker --install-deps`"))

    def run_shell(self, command: str, **kw) -> Result:
        return self.run(shlex.split(command), **kw)
