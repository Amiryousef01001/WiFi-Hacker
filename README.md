# WiFi-Hacker

<div dir="rtl">

**ابزار ارزیابی امنیت وای‌فای WPA2 برای پروژهٔ درسی** — یک خط فرمان که کل مسیر
«شناسایی ← کشف کلاینت ← دی‌اتنت ← گرفتن Handshake ← بررسی آفلاین رمز ← گزارش»
را خودکار انجام می‌دهد و در انتها رمز بازیابی‌شده و نسخهٔ مقاومت آن را چاپ می‌کند.

> ⚠️ **فقط روی شبکه‌ای استفاده کن که مالکش هستی یا اجازهٔ کتبی داری.**
> ابزار قبل از هر کاری یک «دروازهٔ اجازه» (authorization gate) اجرا می‌کند و
> نام اپراتور، مالک شبکه، هدف و زمان را ذخیره می‌کند. استفاده علیه شبکهٔ دیگران
> طبق قانون جرایم رایانه‌ای ایران (مواد ۱ و ۲، مصوب ۱۳۸۸) و قوانین مشابه در
> کشورهای دیگر جرم است.

</div>

---

## What it does

```
[1/7] interface   find the Wi-Fi card, kill interfering services, enable monitor mode
[2/7] recon       scan 2.4 + 5 GHz, list SSIDs / BSSIDs / channel / security / signal
[3/7] target      you pick the network (or --ssid / --bssid)
[4/7] clients     listen on the target channel and list associated client MACs
[5/7] handshake   start airodump-ng, send targeted deauth (aireplay-ng), poll for WPA 4-way
[6/7] audit       offline dictionary audit with aircrack-ng (or hashcat if present)
[7/7] report      Markdown + JSON + HTML report with the key, entropy and hardening advice
```

The recovered passphrase is printed on the last line, e.g.

```
  Password recovered: HomeNet2024
```

## Quick start (CachyOS / Arch)

CachyOS is Arch-based, so packages come from `pacman` with the CachyOS-patched
`aircrack-ng` — the installer detects that automatically.

```bash
git clone <this-repo> && cd WiFi-Hacker

# 1) install everything (system packages + python deps), asks for sudo
python -m wifi_hacker --install-deps

# 2) sanity check
python -m wifi_hacker --check

# 3) run it (needs root for monitor mode + raw sockets)
sudo python -m wifi_hacker
```

No options → fully interactive: the tool scans, shows a table of networks, you
type the number of the target, and the rest happens by itself.

### Unattended (scripted) use

```bash
# pick by SSID, 40 s scan, deauth only if clients exist (default)
sudo python -m wifi_hacker --ssid HomeNet --duration 40 -y

# pick by BSSID (unambiguous when you have a mesh / repeater)
sudo python -m wifi_hacker --bssid AA:BB:CC:DD:EE:FF -y

# use your own wordlist
sudo python -m wifi_hacker --ssid HomeNet --wordlist /usr/share/wordlists/rockyou.txt -y

# force the GPU path (hashcat + hcxtools)
sudo python -m wifi_hacker --ssid HomeNet --engine hashcat -y

# verify YOUR OWN passphrase instead of cracking a wordlist
sudo python -m wifi_hacker --bssid AA:BB:CC:DD:EE:FF --passphrase 'my secret' -y

# re-audit an old capture without touching the radio
sudo python -m wifi_hacker --capture old.cap --bssid AA:BB:CC:DD:EE:FF -y

# show exactly what would run, change nothing
python -m wifi_hacker --ssid DemoNet --dry-run -y
```

### All flags

| Flag | Meaning |
|---|---|
| `--ssid NAME` | target by SSID (skips the picker) |
| `--bssid MAC` | target by BSSID |
| `--channel N` | force the channel |
| `--duration SEC` | recon window, default 25 s |
| `--deauth auto\|always\|never` | deauth policy, default `auto` (only when clients are seen) |
| `--deauth-count N` | frames per client, default 10 |
| `--deauth-timeout SEC` | how long to wait for a handshake, default 45 s |
| `--wordlist FILE` | dictionary to audit with |
| `--engine auto\|aircrack-ng\|hashcat` | offline engine |
| `--passphrase P` | verify one passphrase instead of cracking |
| `--capture FILE` | reuse an existing `.cap` / `.pcap` |
| `--gen-wordlist SSID` | build a targeted wordlist and exit |
| `-o DIR` | output directory (default `./wifi-hacker-runs`) |
| `--keep-monitor` | leave the card in monitor mode afterwards |
| `--install-deps` | detect distro and install missing prerequisites |
| `--check` | prerequisites + authorization check, then exit |
| `--show-authorization` / `--revoke-authorization` | inspect / delete the consent record |
| `--dry-run` | print commands, simulate the flow, change nothing |
| `-y` | non-interactive |

## Wordlists — three sources, automatic

1. `--wordlist PATH` — used verbatim.
2. Installed `rockyou` (from the `wordlists` / `seclists` package) if present.
3. **Generated locally** from the target SSID: SSID + every common suffix
   (`123`, `1234`, `!`, years), `SSID` + `2024..2026`, seasons, common router
   words, ISP default formats (`TP-LINK_xxxx`, `Archer_xxxx`, `ZXHNxxxx`,
   `MERCURY_xxxx`, `Tenda_xxxx`…), numeric/date patterns and a small mixed-case
   skeleton. Roughly 100–400k candidates — enough for a lab run in minutes.

```bash
python -m wifi_hacker --gen-wordlist HomeNet -o ./wordlists
```

## Output

Each run gets its own folder:

```
wifi-hacker-runs/HomeNet-20261204-162306/
├── report.md          # the submission-ready report (10 sections)
├── report.html        # same, standalone, printable
├── report.json        # machine readable (timeline, hashes, everything)
├── capture-01.cap     # the raw capture that was audited
├── scan-01.csv        # recon dump
├── wifi-hacker-wordlist.txt
└── scan.log, capture.log
```

`report.md` contains: authorization record → target properties → the full AP
table → client list → handshake evidence (which EAPOL messages) → audit result
(engine, candidates, duration) → **password strength verdict** → hardening
advice → timestamped timeline → method notes.

## Requirements

* Linux, root/sudo, a Wi-Fi card that supports **monitor mode + packet injection**
  (internal laptop cards often do monitor mode but *not* injection; a cheap
  USB adapter with Atheros AR9271 / RTL8812AU / MT7612U works well).
* `aircrack-ng` suite (`airmon-ng`, `airodump-ng`, `aireplay-ng`, `aircrack-ng`),
  `iw`, `ip`.
* Optional: `hashcat` + `hcxtools` (GPU acceleration), `scapy` (better handshake
  inspection), `rich` (prettier output).

The installer prints exactly which of these are missing and installs them with
the right package manager for Arch/CachyOS, Debian/Ubuntu/Kali, Fedora, openSUSE.

## Notices

* `airmon-ng check kill` stops NetworkManager / `wpa_supplicant`: **your own
  internet drops during the audit**. It is restored when the run finishes
  (managed mode is put back unless `--keep-monitor`).
* Deauthentication briefly disconnects clients on the target network. Keep the
  count low (`--deauth-count 5`) on networks with people working.
* The last line of the report reminds you to redact the recovered key before
  handing a report in.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest -q          # 29 tests, no hardware needed
```

The test suite covers the airodump-ng CSV/UI parsers, EAPOL message decoding
(synthetic 4-way handshakes are built byte by byte in `tests/pcap_builder.py`),
the wordlist generator, strength scoring, report rendering, the command runner
and a full end-to-end `--dry-run` of all seven phases.

See [`docs/architecture.md`](docs/architecture.md) for the module map and
[`docs/troubleshooting.md`](docs/troubleshooting.md) for driver/capture problems.

## License

MIT — for education and authorized testing only.
