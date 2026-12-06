# mt6789-wifi-monitor

> Monitor-mode 802.11 capture on the **internal** Wi-Fi of MediaTek MT6789 (Helio G99) phones — no external USB adapter, 2.4 and 5 GHz.

[![license](https://img.shields.io/badge/license-GPL--2.0-blue)](LICENSE)
![platform](https://img.shields.io/badge/platform-Android%2016%20%E2%80%A2%20MT6789-3ddc84)
![chip](https://img.shields.io/badge/chip-connac2%20%E2%80%A2%20Helio%20G99-orange)
![bands](https://img.shields.io/badge/bands-2.4%20%2B%205%20GHz-blueviolet)
![adapter](https://img.shields.io/badge/external%20adapter-none-success)
![status](https://img.shields.io/badge/status-PoC%20%2F%20research-yellow)

The stock driver exposes no monitor mode: it never advertises the `monitor`
interface type, its promiscuous entry points are stubs, and the built-in sniffer
code has no call path. The radio still receives every frame on-channel — the chip
just drops what isn't addressed to us, before the driver sees it. This opens the
chip's hardware RX filter and lifts the frames off the driver's RX path with a
kprobe.

|  |  |
|---|---|
| **Device** | Redmi Note 13 Pro 4G / POCO M6 Pro (`emerald`) |
| **SoC / chip** | MediaTek MT6789 (Helio G99), connac2 internal Wi-Fi |
| **Kernel** | stock Google GKI `6.12.30-android16-5` (Android 16) |
| **Needs** | root only — no unlocked bootloader, no external adapter |
| **2.4 GHz data-lock** | ✅ working (verified on-device) |
| **5 GHz discovery** | ✅ working (channel hop) |
| **5 GHz data-lock** | ⬜ open — band-1 RFCR ([docs/BAND1-5GHZ.md](docs/BAND1-5GHZ.md)) |

## How it works

```mermaid
flowchart LR
    A["802.11 frames on the channel"] --> B{"chip RX filter RFCR 0x820f5000"}
    B -->|"default 0x000cef1b"| X["dropped inside chip"]
    B -->|"monx writes 0x0000e00b"| C["driver RX: nicRxProcessDataPacket"]
    C --> D["monx4 kprobe: copy raw RX buffer"]
    D --> E["/proc/monx4 (kfifo)"]
    E --> F["wrap_pcap.py: radiotap pcap"]
    F --> G["Wireshark / airodump-ng"]
```

`monx.ko` writes the chip's RX filter register in **normal mode** (association
stays up), clearing the `DROP_*` bits so the chip forwards the whole channel.
`monx4.ko` kprobes the driver RX entry points and copies each raw chip RX buffer
(connac RXD + the 802.11 frame) into a kfifo at `/proc/monx4`. On the host,
`wrap_pcap.py` wraps the frames in radiotap and `dev_inventory.py` inventories
APs and probing clients. Full detail: [docs/MECHANISM.md](docs/MECHANISM.md),
[docs/REGISTERS.md](docs/REGISTERS.md).

## What works

- Full traffic capture on the associated channel (all stations) → radiotap pcap,
  including foreign data frames whose payload is encrypted (headers stay clear).
- Channel-hop survey of every nearby AP across 2.4 and 5 GHz.
- WPA/WPA2 4-way handshake and PMKID extraction → hashcat `22000`
  (needs another client reconnecting on the tuned 2.4 GHz channel).
- Output opens in Wireshark / tshark / airodump-ng.

Last on-device check: an 8 s hop captured 162 frames and enumerated 6 APs across
channels 6/11/12/44 (2.4 + 5 GHz), no kernel panic. Modules built from `src/`.

## Capture a WPA handshake

Once the RX filter is open, EAPOL frames are ordinary data frames on the tuned
channel, so a handshake that happens during the capture is already in the raw
dump. `handshake_capture.sh` keeps the filter open and `eapol_extract.py` picks
the 4-way messages out, writes an EAPOL pcap and a ready-for-hashcat `22000`
file (or a PMKID `WPA*01` line).

```sh
adb push monx.ko monx4.ko scripts/handshake_capture.sh /data/local/tmp/
# associate the phone to the target AP (or any AP on the same channel), then:
adb shell su -c 'sh /data/local/tmp/handshake_capture.sh 180'
#   while it runs, make a client (re)connect to the target AP
adb pull /data/local/tmp/monx4_cap.bin
python3 scripts/eapol_extract.py monx4_cap.bin --ssid "TargetNet"
#   -> monx4_cap.eapol.pcap (Wireshark) and monx4_cap.22000
hashcat -m 22000 monx4_cap.22000 wordlist.txt
```

A complete 4-way handshake needs **both** directions: M1/M3 from the AP and
M2/M4 from the client. The phone is receive-only, so the client that reconnects
must be another device — there is no deauth/injection in this project. PMKID
needs only M1. Foreign data-lock is 2.4 GHz for now; 5 GHz needs the band-1
RFCR. Details and how to force a reconnect: [docs/HANDSHAKE.md](docs/HANDSHAKE.md).

## Android app (APK)

The `android/` project wraps the same capture and extractor in a one-screen app.
It bundles `monx.ko`, `monx4.ko` and `handshake_capture.sh`, runs them through
root (KernelSU / Magisk), then extracts the handshake on the phone — no Python
or PC needed for the `.22000`.

Build it in CI: **Actions → build-apk → Run workflow**, wait for the green run
and download the `mt6789-monitor-debug` artifact. Install the debug APK with
`adb install -r app-debug.apk`.

- Start/Stop capture, Extract, and share `.22000` / `.eapol.pcap` / raw dump.
- The extractor is a Kotlin port of `eapol_extract.py`; a JVM unit test
  recomputes PMKID and EAPOL MICs against a known PSK on every build.
- If the bundled modules don't match your kernel/firmware, put custom
  `monx.ko` and `monx4.ko` in `/sdcard/Download/mt6789-monitor/`; the app uses
  those instead (and falls back to the bundled copy if the copy fails).
- Grant superuser to **MT6789 Monitor** in KernelSU Next / Magisk. The app
  checks root on launch and shows the kernel release.
- Keep the app open while capturing (first version runs in the activity and
  holds a wake lock); Stop sends `SIGTERM` via `/data/local/tmp/monx_capture.pid`.

<details>
<summary><b>Quick start</b> — build, push, capture</summary>

```sh
# build (see docs/BUILD.md for the toolchain and the CRC trick)
cd src && KDIR=~/gki-src make          # -> monx.ko, monx4.ko
# or use prebuilt/ if your device runs the same firmware

adb push monx.ko monx4.ko scripts/*.sh /data/local/tmp/

# capture the current channel's traffic (stay associated to lock the channel):
adb shell su -c 'sh /data/local/tmp/mon_capture.sh 8'
adb pull /data/local/tmp/monx4_cap.bin
python3 scripts/wrap_pcap.py monx4_cap.bin capture.pcap     # -> Wireshark

# or survey every nearby AP (channel hop):
adb shell su -c 'sh /data/local/tmp/hop_capture.sh 20'
adb pull /data/local/tmp/monx4_cap.bin
python3 scripts/dev_inventory.py monx4_cap.bin              # AP + client list

# or wait for a WPA 4-way handshake / PMKID on the current channel:
adb shell su -c 'sh /data/local/tmp/handshake_capture.sh 180'
adb pull /data/local/tmp/monx4_cap.bin
python3 scripts/eapol_extract.py monx4_cap.bin             # -> .22000
```

Read a chip register live (normal mode): `sh scripts/read_reg.sh 0x820f5000`.
</details>

<details>
<summary><b>Repo layout</b></summary>

```
src/         monx.c (RFCR writer), monx4.c (kprobe capture), Makefile
scripts/     capture (device, sh) + post-processing (host, python) + read_reg.sh
             mon/hop/handshake capture, wrap_pcap, eapol_extract, dev_inventory
android/     APK: Kotlin UI, root capture, EAPOL extractor, bundled modules/assets
docs/        MECHANISM, REGISTERS, HQA-PROTOCOL, BUILD, BAND1-5GHZ, HANDSHAKE
reference/   device kernel config, symbol CRCs, HQA command table, pentest fragment
prebuilt/    modules + HQA tools built for the emerald kernel (see prebuilt/README)
.github/     workflows: build.yml (kernel modules), build-apk.yml (debug APK)
```
</details>

## Limits (hardware, not fixable in software)

- One radio = one channel at a time; "whole area" = channel hopping.
- 2.4 + 5 GHz only (802.11ac chip). No 6 GHz.
- WPA2 unicast payloads stay encrypted under each station's key — the capture
  sees the frames, not the cleartext, like any sniffer.
- Continuous 5 GHz **data** capture needs the band-1 RFCR, not mapped yet
  ([docs/BAND1-5GHZ.md](docs/BAND1-5GHZ.md) — how to find it); 5 GHz
  **discovery** (beacons via hopping) works.

## Safety

Everything here is volatile and reversible: register writes are RAM (a reboot
restores defaults), `rmmod` removes the modules, and nothing is written to flash,
EEPROM, or efuse. Do not issue HQA/efuse **write** commands
([docs/HQA-PROTOCOL.md](docs/HQA-PROTOCOL.md)) — those can be permanent.

Use it only on networks and devices you are authorized to test. Captures contain
other people's frames and MAC addresses; handle accordingly.

## Provenance

`monx4.c` is the original source. `monx.c` was reconstructed from its documented
module interface (the original was lost) and re-verified on-device. The HQA tools
in `prebuilt/` are binary-only for the same reason; the protocol to rebuild them
is documented. The vendor driver, firmware, ROM images, and partition dumps this
was reversed from are **not** included (proprietary).

## License

GPL-2.0 for the kernel modules (`src/`). See [LICENSE](LICENSE).
