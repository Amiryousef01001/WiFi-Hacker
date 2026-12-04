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
[1/9] wordlist    you point it at a wordlist (validated) or ask it to build one
[2/9] hardware    lists every adapter: driver, phy, bus, and CAN IT DO THE JOB?
                  (monitor mode ✔/✖, deauth injection ✔/✖, 2.4/5 GHz)
[3/9] monitor     `airmon-ng check kill` + monitor mode on the chosen adapter
[4/9] recon       scan 2.4 + 5 GHz: SSID / BSSID / channel / security / signal
[5/9] target      you pick the network from the table (or --ssid / --bssid)
[6/9] clients     list the client MACs associated with the target
[7/9] handshake   airodump-ng + targeted deauth (aireplay-ng), poll for the WPA 4-way
[8/9] audit       offline dictionary audit: aircrack-ng (or hashcat if installed)
[9/9] report      Markdown + JSON + HTML: the key, its entropy, hardening advice
```

Step 2 is a read-only inventory first: it reports what each adapter *is* and
whether it can monitor/inject, and only adapters that can monitor are offered
for the audit. Intel (`iwlwifi`) is common on laptops: monitor ✔, injection ✖ —
the tool then switches itself to passive capture automatically.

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

# 3) see what your Wi-Fi hardware can actually do (no changes, no root needed)
python -m wifi_hacker --list-adapters

# 4) run it (needs root for monitor mode + raw sockets)
sudo python -m wifi_hacker
```

No options → fully interactive, in this order:

1. **Wordlist** — it asks for a path, validates it (exists, readable, not
   compressed, really one candidate per line) and shows the candidate count.
   Press Enter to accept an installed `rockyou`, or type `gen` to build one from
   the SSID later.
2. **Adapters** — prints a table of every wireless interface with driver, phy,
   bus, adapter name and `monitor ✔ / injection ✖`, plus a verdict
   (🟢 excellent / 🟨 monitor-only / 🟥 unusable). If more than one adapter can
   do the job, you pick one.
3. **Monitor mode** → **scan** → **table of networks** → you type the number of
   the target (or its SSID) and the rest runs by itself.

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
| `--list-adapters` | inventory only: interfaces, drivers, monitor/injection capability |
| `--probe` | really round-trip an adapter through monitor mode to test it (restores it) |
| `--keep-monitor` | leave the card in monitor mode afterwards |
| `--install-deps` | detect distro and install missing prerequisites |
| `--check` | prerequisites + authorization check, then exit |
| `--show-authorization` / `--revoke-authorization` | inspect / delete the consent record |
| `--dry-run` | print commands, simulate the flow, change nothing |
| `-y` | non-interactive |

## Adapter capability check

`--list-adapters` needs no root and changes nothing:

```
   iface  driver     phy   bus  adapter            capability
─────────────────────────────────────────────────────────────────────
🟢  wlan1  ath9k_htc  phy1  usb  AR9271 802.11n     monitor ✔ / injection ✔
🟨  wlan0  iwlwifi    phy0  pci  Intel AX201        monitor ✔ / injection ✖
```

The verdict combines three sources: a driver knowledge table (29 drivers),
what `iw phy` advertises (`Supported interface modes`, 2.4/5 GHz channel lists),
and optionally a real monitor-mode round-trip (`--probe`). With `--probe` the
card really is switched to monitor mode and restored to managed mode right away.

## Wordlists — three sources, automatic

1. `--wordlist PATH` (or the path you type at step 1) — validated, then used verbatim.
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

* Adapters that cannot inject (Intel, most Broadcom) are detected up front and
  the run continues in passive mode instead of failing at the deauth step.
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
python -m pytest -q          # 49 tests, no hardware needed
```

The test suite covers the airodump-ng CSV/UI parsers, EAPOL message decoding
(synthetic 4-way handshakes are built byte by byte in `tests/pcap_builder.py`),
adapter/driver verdicts (with a scripted `iw`), wordlist validation and the
interactive prompt, the wordlist generator, strength scoring, report rendering,
the command runner and a full end-to-end `--dry-run` of all nine phases.

See [`docs/architecture.md`](docs/architecture.md) for the module map and
[`docs/troubleshooting.md`](docs/troubleshooting.md) for driver/capture problems.

## License

MIT — for education and authorized testing only.

### Real-hardware troubleshooting (Intel / CachyOS)

- Intel `iwlwifi` / `iwlmvm` injection is **unverified**, not categorically
  impossible. Firmware and kernel matter. Automatic mode defaults to passive
  capture for these adapters; explicit authorized active testing remains an
  operator decision. `Sending DeAuth` indicates transmission attempts, not
  receiver acknowledgement or a successful client disconnection (PMF may
  prevent this).
- Direct `iw` monitor mode may keep the name `wlan0`; `airmon-ng` may create
  `wlan0mon` instead. Use the actual monitor interface shown by `iw dev` and by
  the program, not a guessed name. Monitor reuse is restricted to the selected
  PHY so a second adapter is not accidentally used.
- A targeted capture must use the AP's advertised channel. Selecting channel 6
  for a channel-11 AP can produce an empty capture. The app already passes the
  selected target's channel; an explicit `--channel` override must be correct.
- A passive window can end without a usable handshake; a later capture can
  succeed because a client reconnects later. A terminal screenshot alone cannot
  establish that both captures contain the same packets.
- EAPOL key information is parsed in network byte order. Regression fixtures
  now use standard big-endian EAPOL fields and a standard 24-byte data header.
  Detection retries the raw reader and target-filtered hcxtools EAPOL output;
  the capture is checked again after the writer exits and flushes its file.
- Airodump's `WPA handshake` banner does **not** establish that a WPA3-SAE
  connection is susceptible to an offline WPA2 dictionary audit. A four-way
  exchange also occurs with SAE-derived keys; only a WPA2-PSK exchange in a
  transition network is relevant to this tool's dictionary-audit workflow.
- Paths pasted with one matching pair of single or double quotes are accepted
  by the wordlist prompt, including paths containing spaces.

### Only one network appears

Recon defaults to 60 seconds on 2.4 GHz (`--band bg`), matching airodump-ng's
usual band rather than spreading a short scan across both bands. For 5 GHz
choose `--band a`; for both choose `--band abg --duration 120`. Visibility is
not guaranteed: signal, allowed channels, radio support and scan time matter.
The scanner retains devices seen in earlier snapshots if the live CSV is
partially rewritten. An early scanner exit now reports an error and the path
to `scan.log`. If visibility still differs from a manual scan, retain the run's
`scan.log` and `scan-01.csv` for comparison (these contain nearby network IDs;
review/redact before sharing). Missing password recovery is a separate issue:
inspect the handshake/audit status rather than assuming a longer scan fixes it.

اینا رو من میگم   

sudo airomong-ng start wlan0mon 

با این همه شبکه ها رو نشون میده   

بعد اینو میزنیم و شبکه ای که انتخاب کردیم   

sudo airodump-ng --bssid -c -w wlan0mon  

اون جاهای خالی رو اطلاعات اون شبکه پر میکنی   

بعد هم این

sudo aireplay-ng --deauth 10  [mac address] wlan0mon



اینجا handshake رو میگیریم 

بعد 

sudo aircrack-ng -w rockyou.txt capture.cap [handshake file]



و بعد هم همه چی رو میده

اون تیکه رو هم نزدم چون نمیزاشت بفرستم

### Monitor setup matching the manual workflow

The default monitor backend now actually honors `prefer_airmon=True`: it starts
`airmon-ng` on the selected existing interface, discovers the resulting monitor
interface on the same PHY, and passes that name to scan and capture commands.
If airmon fails, direct iw setup remains a fallback. This aligns setup with the
reported successful manual workflow; real-hardware visibility is not guaranteed.
The executable is `airmon-ng` (not `airomong-ng`); it enables monitor mode, while
`airodump-ng` lists networks. Do not assume a monitor interface already exists.
The later targeted capture already supplies the selected BSSID and channel and
an output prefix. Existing active-testing and offline-audit options remain
subject to authorization; the default for unverified Intel injection remains
passive. A dictionary audit does not guarantee password recovery, particularly
for SAE sessions. The Persian workflow notes above are retained as user notes.

### Audit results must match what actually ran

If `aircrack-ng` exits without `KEY FOUND` and without the dictionary-exhausted
message, the audit is reported as **not completed**, never as "password not in
wordlist". The raw output is saved as `aircrack.log` beside the capture file.
Hashcat/hcxtools is recommended for the faster path: `sudo pacman -S --needed hashcat hcxtools`.

### Ownership is confirmed per network

The terms are accepted once per machine. Before any capture, deauth or
password test, the chosen network is shown and you are asked whether it is
yours (or you have the owner's written permission), who the owner is, and to
type the network's name to confirm. The answer is stored per BSSID in
`~/.local/share/wifi-hacker/authorized_targets.json`, so a network already
confirmed on this machine is not asked again, while a different network always
is. `--show-authorization` lists confirmed networks; `--revoke-authorization`
removes them. Non-interactive (`-y`) runs refuse networks not yet confirmed.
