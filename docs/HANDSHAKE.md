# Capturing a WPA/WPA2 handshake

The internal radio cannot transmit monitor frames, but it does **receive** the
whole channel once the RFCR filter is open. EAPOL frames are ordinary data
frames, so they arrive on the same RX path as everything else and `monx4` copies
them out. Nothing here injects or deauthenticates.

```
client (re)connects ──► AP ─┐
                            ├─ EAPOL M1/M2/M3/M4 on the tuned channel
client           ◄──── AP ──┘
                            └─► monx4 RX kprobe ─► monx4_cap.bin
                                                   └─► eapol_extract.py
                                                        ├─ .eapol.pcap
                                                        └─ .22000 (hashcat -m 22000)
```

Host-side extraction is validated against a synthetic known-PSK handshake
(PMKID plus M2/M3/M4 EAPOL lines, MIC recomputed independently); on-device
success depends on a foreign client actually reconnecting during the capture.

## What you need

- Root and the two modules (`monx.ko`, `monx4.ko`) in `/data/local/tmp`.
- The phone **associated** to the target AP (or any AP on the same channel) so
  the radio stays parked on that channel.
- A **second client** that (re)connects to the target AP during the capture.
- 2.4 GHz for foreign data. 5 GHz data-lock is still open
  ([BAND1-5GHZ.md](BAND1-5GHZ.md)); 5 GHz beacons are still visible via hopping.

## Run

```sh
adb push monx.ko monx4.ko scripts/handshake_capture.sh /data/local/tmp/
adb shell su -c 'sh /data/local/tmp/handshake_capture.sh 180'
#   while it runs, make the other client reconnect (see below)
adb pull /data/local/tmp/monx4_cap.bin
python3 scripts/eapol_extract.py monx4_cap.bin --ssid "TargetNet"
hashcat -m 22000 monx4_cap.22000 wordlist.txt
```

`handshake_capture.sh [seconds] [iface]` defaults to 120 s and `wlan0`. Pass `0`
to run until Ctrl-C. It opens band-0 RFCR (`0x820f5000 = 0x0000e00b`), re-applies
it every second (scans and roaming reset it), drains `/proc/monx4` every 200 ms,
and restores `0x000cef1b` on exit.

## Why a second client

A crackable 4-way handshake needs both directions:

| frame | direction | contains |
|---|---|---|
| M1 | AP → client | ANonce, PMKID (often) |
| M2 | client → AP | SNonce, MIC |
| M3 | AP → client | ANonce, MIC, GTK |
| M4 | client → AP | MIC (nonce is often zero) |

The phone's own M2/M4 are **transmitted** by its own station, and the kprobe is
on the RX path only. So the phone's own reconnect yields M1/M3 but not a usable
M2/M4. Capture another station instead. Without a deauth/injection path there is
no way to force a handshake from a client you do not control; wait for one of
these on a network you are authorized to test:

- toggle the client's Wi-Fi off/on, or forget/rejoin the network;
- power-cycle an IoT device / TV / printer that reconnects automatically;
- let a phone roam between APs with the same SSID;
- connect a second test device of your own.

## PMKID (message 1 only)

If the AP puts a PMKID KDE (`dd 14 00 0f ac 04 …`) in M1, a single M1 is enough.
The extractor writes a `WPA*01` line and you can skip waiting for M2–M4:

```sh
python3 scripts/eapol_extract.py monx4_cap.bin --ssid "TargetNet"
hashcat -m 22000 monx4_cap.22000 wordlist.txt
```

PMKID is not present on every AP; WPA3/SAE and some WPA2 APs omit it.

## Output

`eapol_extract.py` writes:

- `<prefix>.eapol.pcap` — beacons/probe responses and EAPOL frames, radiotap,
  opens in Wireshark (`wlan.fc.type_subtype == 0x08 || eapol`).
- `<prefix>.22000` — hashcat lines:
  - `WPA*01*PMKID*AP*STA*ESSID***`
  - `WPA*02*MIC*AP*STA*ESSID*NONCE*EAPOL*MESSAGEPAIR`

The SSID comes from a captured beacon/probe response. If none was captured, pass
`--ssid "Name"` (UTF-8) or `--ssid-hex 4d79 4e65 74` (raw bytes). Use `--bssid`
to keep only one AP, `--out` to choose the prefix, `-v` to list the frames.

Message pairs (as in hcxtools): `00` M1+M2, `02` M3+M2, `03` M2+M3, `04`
M3+M4, `01` M1+M4, `05` M3+M4. The extractor only emits a pair when the
nonces/MIC are actually usable: M4 with a zero nonce is dropped for `01/04/05`,
and identical `(MIC, AP, STA, SSID, nonce, EAPOL)` tuples are deduplicated.

## Troubleshooting

| symptom | check |
|---|---|
| `monx4 insmod fail` | module built for the running kernel? `ra`/`ua` found in `/proc/kallsyms`? |
| no EAPOL frames | associated to the target channel? 2.4 GHz? filter reopened? client actually reconnected? |
| `no usable handshake/PMKID` | only beacons captured, or M2/M4 came from the phone itself; capture another client |
| `warning: … skipped - no SSID` | pass `--ssid` / `--ssid-hex` |
| handshake rejected by hashcat | capture again; the EAPOL length was probably truncated (kfifo overrun) |
| 5 GHz AP, no client data | needs the band-1 RFCR; not mapped yet ([BAND1-5GHZ.md](BAND1-5GHZ.md)) |

## Scope

Only use this on networks and clients you are authorized to test. The capture
contains other people's frames and MAC addresses; the handshake is only useful
against a network whose key you are entitled to recover.
