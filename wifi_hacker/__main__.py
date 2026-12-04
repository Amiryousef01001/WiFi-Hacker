"""Entry point: `python -m wifi_hacker [options]` or the `wifi-hacker` script."""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from . import console as ui
from .consent import ensure_authorization, prompt_for_authorization, load_authorization
from .deps import check_all, install, is_root, has_sudo
from .distro import detect, install_hint
from .runner import CommandRunner
from .session import Session, SessionConfig
from .wordlist import generate

BANNER = r"""
 __        __ ___ _____ _     _   _    _   _    _   _  ___ _  _____ ___
 \ \      / /|_ _|  ___| |   | | | |  / \  | |  / \ | |/ (_) |/ / __| _ \
  \ \ /\ / /  | || |_  | |   | |_| | / _ \ | | / _ \| ' /| | ' /| _||   /
   \ V  V /   | ||  _| | |___|  _  |/ ___ \| |/ / \ \ . \| | . \| |_| |\
    \_/\_/   |___|_|   |_____|_| |_/_/   \_\_/_/   \_\_|\_\_|_|\_\___|___/
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wifi-hacker",
        description="Authorized WPA2 Wi-Fi security audit (educational). "
                    "Recon → clients → deauth → handshake → offline audit → report.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  sudo python -m wifi_hacker                     # interactive, fully automatic
  sudo python -m wifi_hacker --ssid HomeNet --duration 30
  sudo python -m wifi_hacker --bssid AA:BB:CC:DD:EE:FF --deauth always
  sudo python -m wifi_hacker --wordlist rockyou.txt
  sudo python -m wifi_hacker --passphrase 'mypassword'   # verify the owner's own key
  sudo python -m wifi_hacker --capture old.cap --bssid AA:BB:CC:DD:EE:FF
  sudo python -m wifi_hacker --dry-run                   # show commands only
""")
    g = p.add_argument_group("target selection")
    g.add_argument("--ssid", help="SSID to audit (skips the interactive picker)")
    g.add_argument("--bssid", help="BSSID (AP MAC) to audit — unambiguous with repeaters")
    g.add_argument("--channel", type=int, help="force the channel (2.4 GHz: 1-14)")
    g.add_argument("--duration", type=int, default=60,
                   help="reconnaissance scan duration in seconds (default: 60)")

    g.add_argument("--band", choices=["bg", "a", "abg"], default="bg",
                   help="scan band: bg=2.4 GHz (default), a=5 GHz, abg=both")

    g = p.add_argument_group("attack options")
    g.add_argument("--deauth", choices=["auto", "always", "never"], default="auto",
                   help="when to send deauth frames (default: auto when clients exist)")
    g.add_argument("--deauth-count", type=int, default=10,
                   help="deauth frames per client (default: 10)")
    g.add_argument("--deauth-timeout", type=int, default=45,
                   help="seconds to wait for a handshake after deauth (default: 45)")

    g = p.add_argument_group("password auditing")
    g.add_argument("--wordlist", help="wordlist to use (default: rockyou, else generated)")
    g.add_argument("--engine", choices=["auto", "aircrack-ng", "hashcat"], default="auto",
                   help="offline audit engine (default: auto)")
    g.add_argument("--passphrase",
                   help="verify a specific passphrase instead of cracking a wordlist")
    g.add_argument("--capture", metavar="FILE",
                   help="reuse an existing .cap/.pcap instead of capturing a new one")
    g.add_argument("--gen-wordlist", metavar="SSID",
                   help="only generate a targeted wordlist for SSID and exit")

    g = p.add_argument_group("output & behaviour")
    g.add_argument("-o", "--out", default="./wifi-hacker-runs",
                   help="directory for captures and reports")
    g.add_argument("--probe", action="store_true",
                   help="really round-trip each adapter through monitor mode to test it "
                        "(restores managed mode afterwards)")
    g.add_argument("--list-adapters", "--adapters", "-l", dest="list_adapters",
                   action="store_true",
                   help="only list wireless adapters, drivers and capabilities, then exit")
    g.add_argument("--keep-monitor", action="store_true",
                   help="leave the interface in monitor mode afterwards")
    g.add_argument("--no-color", action="store_true")
    g.add_argument("-y", "--yes", action="store_true",
                   help="skip interactive confirmations when possible")
    g.add_argument("--dry-run", action="store_true",
                   help="print the commands without running them")
    g.add_argument("--install-deps", action="store_true",
                   help="detect the distro and install missing prerequisites")
    g.add_argument("--check", action="store_true",
                   help="verify prerequisites and authorization, then exit")
    g.add_argument("--show-authorization", action="store_true",
                   help="print the stored authorization record")
    g.add_argument("--revoke-authorization", action="store_true",
                   help="delete the stored authorization record")
    g.add_argument("--version", action="version", version=f"WiFi-Hacker {__version__}")
    return p


def cmd_install(args) -> int:
    distro = detect()
    runner = CommandRunner(dry_run=args.dry_run)
    print(ui.bold("\nWiFi-Hacker prerequisite installer"))
    return install(distro, runner, assume_yes=args.yes)


def cmd_generate_wordlist(ssid: str, args) -> int:
    os.makedirs(args.out, exist_ok=True)
    path = generate(args.out, ssid=ssid)
    ui.ok(f"wordlist written to {path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.no_color:
        os.environ["NO_COLOR"] = "1"

    print(ui.magenta(BANNER))
    print(ui.dim("  WPA2 Wi-Fi security audit · for networks you own or may test\n"))

    if getattr(args, "adapters", False):
        args.list_adapters = True

    if args.show_authorization:
        auth = load_authorization()
        if not auth:
            ui.warn("no authorization on record")
            return 1
        for k, v in auth.to_dict().items():
            ui.kv(k, v)
        from .consent import load_target_grants
        for g in load_target_grants():
            ui.kv(f"network {g.get('ssid') or '(hidden)'}",
                  f"{g.get('bssid')} owner={g.get('owner')} at {g.get('timestamp_utc')}")
        return 0

    if args.revoke_authorization:
        from .consent import AUTH_FILE, revoke_target_grants
        removed = revoke_target_grants()
        if AUTH_FILE.exists():
            AUTH_FILE.unlink()
            ui.ok("authorization revoked")
        if removed:
            ui.ok(f"removed {removed} confirmed network(s)")
        if not AUTH_FILE.exists() and not removed:
            ui.warn("nothing to revoke")
        return 0

    if args.gen_wordlist:
        return cmd_generate_wordlist(args.gen_wordlist, args)

    if args.install_deps:
        return cmd_install(args)

    distro = detect()
    ui.kv("distribution", distro.pretty_name)
    runner = CommandRunner(dry_run=args.dry_run)

    ready = check_all(runner)
    if not ready:
        if args.yes or args.dry_run:
            install(distro, runner, assume_yes=True)
        else:
            ui.warn("prerequisites are missing")
            print("  run: " + ui.cyan("python -m wifi_hacker --install-deps"))
            print("  or:  " + ui.cyan(install_hint(distro)))
            return 1

    if args.list_adapters:
        from .adapters import inspect_interfaces, print_inventory
        reports = inspect_interfaces(runner, probe=args.probe)
        if not reports:
            ui.error("no wireless interfaces found")
            return 1
        print_inventory(reports)
        return 0

    if args.check:
        ok = check_all(runner)
        ui.ok("prerequisites OK") if ok else None
        auth = load_authorization()
        if auth:
            ui.ok(f"authorization on record ({auth.operator}, {auth.timestamp_utc})")
        else:
            ui.warn("no authorization recorded yet")
        return 0 if ok else 1

    if not is_root() and not has_sudo():
        ui.error("this tool needs root (monitor mode + raw sockets) and sudo is not available")
        return 1
    if not is_root():
        ui.info("sudo will ask for your password for the privileged steps")

    auth = ensure_authorization(args.ssid)
    if not auth.accepted_terms:
        return 1

    cfg = SessionConfig(
        ssid=args.ssid,
        bssid=args.bssid,
        channel=args.channel,
        duration=0 if args.dry_run else args.duration,
        band=args.band,
        deauth=args.deauth,
        deauth_count=args.deauth_count,
        deauth_timeout=args.deauth_timeout,
        wordlist=args.wordlist,
        engine=args.engine,
        out_dir=args.out,
        probe=args.probe,
        keep_monitor=args.keep_monitor,
        capture=args.capture,
        passphrase=args.passphrase,
        dry_run=args.dry_run,
        interactive=not args.yes,
    )
    return Session(cfg, auth).run()


if __name__ == "__main__":
    sys.exit(main())
