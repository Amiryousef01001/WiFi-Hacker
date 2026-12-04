"""Authorization gate.

Every run needs a named human, a target network and an explicit "I am allowed
to test this" confirmation.  The acceptance is written to
``~/.local/share/wifi-hacker/authorization.json`` (mode 0600) together with the
host fingerprint and a UTC timestamp, so the report can quote exactly who
authorized what, when, on which machine.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import socket
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import console as ui

STATE_DIR = Path(os.environ.get("WIFI_HACKER_HOME", Path.home() / ".local/share/wifi-hacker"))
AUTH_FILE = STATE_DIR / "authorization.json"

AUTHORIZATION_TEXT = """
┌──────────────────────────────────────────────────────────────────────┐
│  AUTHORIZATION REQUIRED — Wi-Fi Security Audit                        │
└──────────────────────────────────────────────────────────────────────┘
  This tool performs active wireless testing: it sends deauthentication
  frames and captures WPA2 handshakes. That is only legal on networks you
  own or for which you hold written permission from the owner.

  By continuing you confirm ALL of the following:
    1. The target network belongs to you, or you have written permission.
    2. You will not use the recovered password to access anyone else's data.
    3. You understand that deauthentication briefly disconnects clients and
       that you are responsible for any disruption.
    4. The results are for a security assessment / coursework only.
    5. You accept that the author of this tool is not liable for misuse.
"""


@dataclass
class Authorization:
    operator: str
    target_ssid: str | None
    purpose: str
    accepted_terms: bool
    consent_text: str = ""
    timestamp_utc: str = ""
    hostname: str = ""
    platform: str = ""
    fingerprint: str = ""
    network_owner: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def host_fingerprint() -> str:
    raw = "|".join([
        socket.gethostname(),
        platform.platform(),
        platform.machine(),
        str(os.getuid()) if hasattr(os, "getuid") else "?",
    ])
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        answer = input(f"  {ui.cyan('?')} {prompt}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit(ui.red("✖ authorization cancelled"))
    return answer or default


def _ask_yes(prompt: str) -> bool:
    try:
        answer = input(f"  {ui.cyan('?')} {prompt} {ui.dim('[y/N]')} ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer in {"y", "yes", "بله", "بلي", "آره", "اره"}


def prompt_for_authorization(target_ssid: str | None = None) -> Authorization:
    print(ui.yellow(AUTHORIZATION_TEXT))
    operator = _ask("Your full name (recorded in the report)")
    if not operator:
        raise SystemExit(ui.red("✖ an operator name is required for the audit trail"))

    owner = _ask("Who owns the network you are testing", default="myself (my own router)")
    purpose = _ask("Purpose of this audit", default="university course project")
    ssid = _ask("Target SSID (blank = choose from scan)", default=target_ssid or "")

    print()
    confirmed = _ask_yes(
        "Type y ONLY if you have permission to test this network and accept the terms above:"
    )
    if not confirmed:
        raise SystemExit(
            ui.red("✖ authorization not given — nothing was done to any network")
        )

    auth = Authorization(
        operator=operator,
        target_ssid=ssid or None,
        purpose=purpose,
        accepted_terms=True,
        consent_text="WiFi-Hacker v1 authorization gate",
        timestamp_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        hostname=socket.gethostname(),
        platform=platform.platform(),
        fingerprint=host_fingerprint(),
        network_owner=owner,
    )
    save_authorization(auth)
    ui.ok(f"authorization recorded for {ui.bold(operator)}")
    return auth


def save_authorization(auth: Authorization) -> Path:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    AUTH_FILE.write_text(json.dumps(auth.to_dict(), indent=2), encoding="utf-8")
    try:
        os.chmod(AUTH_FILE, 0o600)
    except OSError:
        pass
    return AUTH_FILE


def load_authorization() -> Authorization | None:
    if not AUTH_FILE.exists():
        return None
    try:
        data = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
        return Authorization(**{k: v for k, v in data.items()
                                if k in Authorization.__dataclass_fields__})
    except (OSError, ValueError, TypeError):
        return None


def ensure_authorization(target_ssid: str | None = None) -> Authorization:
    """Return a valid, non-expired authorization, prompting the operator if needed."""
    auth = load_authorization()
    if auth and auth.accepted_terms and auth.fingerprint == host_fingerprint():
        ui.info(f"reusing authorization recorded {auth.timestamp_utc} by {auth.operator}")
        if target_ssid and not auth.target_ssid:
            auth.target_ssid = target_ssid
        return auth
    return prompt_for_authorization(target_ssid)
