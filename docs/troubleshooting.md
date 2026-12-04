# Troubleshooting (CachyOS / Arch, but generally true)

## 1. `no wireless interface found`

```bash
iw dev                # does your card appear?
ip link               # is it rfkill-blocked?
rfkill list           # soft/hard block
sudo rfkill unblock wifi
```

On CachyOS the card is usually `wlan0` (Intel/MediaTek) or `wlp2s0`.
If `iw dev` lists nothing, the driver is missing (`sudo dmesg | grep -i firmware`).

## 2. `could not enable monitor mode on wlan0`

Symptoms: `iw: command failed: Operation not supported (-95)`.

* The card/driver does not support monitor mode at all (some Broadcom and
  most `rtw88` variants). Try `sudo airmon-ng check kill` first, then rerun.
* CachyOS: `sudo pacman -S --needed aircrack-ng iw` and reboot after a kernel
  update (`linux-cachyos` vs `linux-cachyos-lts` mismatched modules is common).
* VMware/VirtualBox guests cannot pass through a Wi-Fi card in monitor mode —
  use a USB adapter passed through to the VM.

## 3. Monitor mode works, but `aireplay-ng --deauth` sends nothing

Your card supports monitor mode but **not injection**. `aireplay-ng` prints
`No such device` or `write failed`. Options:

* Use `--deauth never` and rely on a saved handshake (`--capture old.cap`).
* Use a USB adapter with AR9271 / RTL8812AU / MT7612U chipsets.

## 4. No clients are discovered

* The network is idle (phones asleep). A deauth attempt will wake them.
* You are on the wrong channel — the tool pins the target channel, but 5 GHz
  DFS channels can be sticky: `sudo iw dev wlan0 set channel 36`.
* Many APs use client isolation / PMF (WPA3): deauth is ignored. PMKID capture
  (hcxdumptool) is the alternative; this tool reports PMKID when it is in the
  capture.

## 5. `no complete handshake captured`

* Increase the window: `--deauth-timeout 90`.
* Force deauth even without visible clients: `--deauth always --deauth-count 5`.
* Move closer (`-40 .. -60 dBm` is comfortable). Very strong signals can
  actually overload cheap adapters.
* Check the capture yourself: `aircrack-ng capture-01.cap` — it prints
  `WPA (1 handshake)` if one was captured.

## 6. `Passphrase not in dictionary`

The handshake was fine; the password is simply not in the list. Try, in order:

1. `--wordlist /usr/share/wordlists/rockyou.txt` (install the `wordlists` package).
2. A larger generated list: `--gen-wordlist SSID` (inspect what it produced).
3. GPU: `--engine hashcat` with `hcxtools` installed (`pacman -S hashcat hcxtools`).

## 7. My internet stopped after the run

`airmon-ng check kill` stops NetworkManager. The tool restores managed mode, and
NetworkManager normally reconnects within seconds. If not:

```bash
sudo systemctl restart NetworkManager
```

## 8. `authorization not given`

That is the point of the gate. Run without `--yes`, read the statement, and
confirm — or `--revoke-authorization` to clear an old record on a shared machine.

## 9. Nothing works, I want to see the commands

```bash
python -m wifi_hacker --ssid MyNet --dry-run -y
```

This walks all seven phases, prints every command it *would* run, and writes a
report with clearly marked simulated values.
