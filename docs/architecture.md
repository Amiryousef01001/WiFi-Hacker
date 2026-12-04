# Architecture

```
                    ┌──────────────┐
                    │  __main__.py │  argparse, consent gate, dep check
                    └──────┬───────┘
                           │ SessionConfig + Authorization
                    ┌──────▼───────┐
                    │  session.py  │  the 7-phase orchestration
                    └──┬───┬───┬───┘
       ┌───────────────┘   │   └────────────────┐
┌──────▼──────┐   ┌────────▼────────┐   ┌───────▼────────┐
│ interface.py│   │inspect_handshake│   │   audit.py     │
│ iw/airmon   │   │ csv/ui parsers  │   │ aircrack/hash  │
└──────┬──────┘   └────────┬────────┘   └───────┬────────┘
       │                   │                    │
┌──────▼──────┐   ┌────────▼────────┐   ┌───────▼────────┐
│  runner.py  │   │    pcap.py      │   │  wordlist.py   │
│ subprocess  │   │ EAPOL decoding  │   │ resolve/generate│
└─────────────┘   └─────────────────┘   └────────────────┘
                           │
                  ┌────────▼────────┐   ┌────────────────┐
                  │   strength.py   │   │   report.py    │
                  │ entropy/advice  │   │ md/json/html   │
                  └─────────────────┘   └────────────────┘
```

| Module | Responsibility | Tested by |
|---|---|---|
| `runner.py` | the *only* place that spawns processes; `--dry-run`, timeouts, popen for long runs | `tests/test_runner.py` |
| `consent.py` | authorization record (operator, owner, purpose, host fingerprint, UTC time), 0600 file | `tests/test_consent.py` |
| `distro.py` / `deps.py` | detect CachyOS/Arch/Debian/Fedora/SUSE, map requirements → packages, idempotent install | manual + `--check` |
| `interface.py` | list cards, `iw dev … set monitor control` with `airmon-ng` fallback, `check kill`, restore managed mode | fake-`iw` harness |
| `inspect_handshake.py` | airodump-ng `.csv` and live-UI parsers, handshake header, aireplay counts, aircrack output | `tests/test_parsers.py` |
| `pcap.py` | EAPOL-Key message decoding (pure bytes), scapy *and* built-in pcap reader, PMKID detection, hc22000 conversion | `tests/test_pcap.py` |
| `adapters.py` | interface inventory, driver verdict table (29 drivers), `iw phy` capability probe, optional monitor-mode round-trip | `tests/test_adapters.py` |
| `wordlist.py` | step-1 prompt + validation, rockyou discovery, SSID-targeted generator | `tests/test_wordlist.py`, `tests/test_wordlist_input.py` |
| `audit.py` | aircrack-ng (default) or hashcat mode 22000, result parsing | manual + fake binaries |
| `strength.py` | entropy estimate, pattern findings, score 0–4, hardening recommendations | `tests/test_strength.py` |
| `report.py` | Markdown + JSON + HTML, 10 sections, timeline | `tests/test_report.py` |
| `session.py` | phase ordering, state, cleanup, `--capture`/`--passphrase`/`--dry-run` modes | `tests/test_cli_dryrun.py` |

## Why these decisions

* **One subprocess choke point.** Every external command is auditable in one
  file and `--dry-run` is trivially correct.
* **Parsers are pure functions over text/bytes.** The interesting logic
  (CSV quirks, EAPOL flag bits, hidden SSIDs) is unit-tested on fixtures; the
  radio is only needed for the thin shell around them.
* **Built-in pcap reader.** Scapy sometimes stops at `LLC / Raw` for 802.11
  frames, and it is an optional dependency; the fallback reads the classic pcap
  container and finds `0x888e` (EAPOL) by hand. Verified against synthetic
  captures that contain no real traffic.
* **Deauth defaults to `auto`.** Passive capture first; only nudge clients when
  they actually exist, and never more than `--deauth-count` frames each.
* **Everything is restored.** A `finally` block terminates child processes and
  puts the interface back into managed mode.

## Phase order

```
wordlist → adapters/capability → monitor mode → recon → target → clients
        → deauth+handshake → offline audit → report
```

The wordlist is settled first because it decides the *session* parameters, not
the radio; the adapter check comes before monitor mode so an incapable card is
rejected before anything is changed on the system.

## Data flow of the audit phase

```
capture-01.cap
   ├─ pcap.inspect_pcap()  → EAPOL msgs [1,2,3,4] → complete handshake?
   ├─ aircrack-ng -b BSSID -w wordlist  → "KEY FOUND! [ ... ]"
   └─ hcxpcapngtool → .hc22000 → hashcat -m 22000   (when installed)
                        │
                        ▼
              strength.assess(key)  → score, findings, recommendations
                        │
                        ▼
                 report.write_all() → md + json + html
```
