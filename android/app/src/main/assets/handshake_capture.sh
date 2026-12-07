#!/system/bin/sh
# Capture a WPA/WPA2 4-way handshake on the internal Wi-Fi (no external adapter).
#
# Usage: sh handshake_capture.sh [seconds] [interface]
#   seconds     capture window, default 120 (use 0 to run until Ctrl-C)
#   interface   default wlan0
#
# The radio must already be associated to an AP on the channel you want
# (association is what parks the radio there). Open band-0 RFCR (2.4 GHz) is
# applied automatically and re-applied during the capture. 5 GHz foreign data
# needs the band-1 RFCR, which is still unmapped (docs/BAND1-5GHZ.md).
#
# A complete 4-way handshake has both AP->client (M1/M3) and client->AP
# (M2/M4) frames. This phone only receives, so the client that reconnects must
# be another device on the tuned channel. There is no frame injection here:
# make a client (re)connect yourself - toggle its Wi-Fi, power-cycle an IoT
# device, or wait for a phone to roam.
#
# Output: /data/local/tmp/monx4_cap.bin
# Then on the PC:
#   python3 scripts/eapol_extract.py monx4_cap.bin
#
# Needs monx.ko + monx4.ko in /data/local/tmp. Run as root.
cd /data/local/tmp
SEC=${1:-120}
IFACE=${2:-wlan0}
echo $$ > /data/local/tmp/monx_capture.pid

echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
SM_HEX=$(awk '$3=="priv_driver_set_mcr"{print $1; exit}' /proc/kallsyms)
RA_HEX=$(awk '$3=="register_kprobe"{print $1; exit}' /proc/kallsyms)
UA_HEX=$(awk '$3=="unregister_kprobe"{print $1; exit}' /proc/kallsyms)
SM=""; RA=""; UA=""
[ -n "$SM_HEX" ] && SM="0x$SM_HEX"
[ -n "$RA_HEX" ] && RA="0x$RA_HEX"
[ -n "$UA_HEX" ] && UA="0x$UA_HEX"
KVER=$(uname -r 2>/dev/null)
KREL=$(cat /proc/version 2>/dev/null)

fail(){ echo "ERROR: $*"; exit 1; }
check_mod(){
  M=$1
  [ -f "$M" ] || fail "$M not found in /data/local/tmp"
  VM=$(strings "$M" 2>/dev/null | grep -m1 '^vermagic=' || true)
  [ -n "$VM" ] || VM=$(grep -ao 'vermagic=[^[:cntrl:]]*' "$M" 2>/dev/null | head -1 || true)
  echo "module: $M"
  [ -n "$VM" ] && echo "  $VM"
  KMAJ=$(echo "$KVER" | sed -n 's/^\([0-9]*\.[0-9]*\).*/\1/p')
  MMAJ=$(echo "$VM" | sed -n 's/.*vermagic=\([0-9]*\.[0-9]*\).*/\1/p')
  if [ -n "$KMAJ" ] && [ -n "$MMAJ" ] && [ "$KMAJ" != "$MMAJ" ]; then
    fail "kernel/module vermagic mismatch: kernel=$KMAJ module=$MMAJ. Do NOT insmod this on $KVER (can reboot). Use module built for this exact kernel."
  fi
  if [ -z "$MMAJ" ]; then
    echo "  WARNING: cannot read module vermagic; refusing to guess compatibility"
  fi
  case "$KVER" in
    5.10.209-android12-9-00019-g4ea09a298bb4-ab12292661*) echo "  kernel target: matches known MT6789 Android12 5.10.209 build" ;;
    5.10.*) echo "  WARNING: 5.10 kernel but not the exact verified build; proceed only with a module built for this kernel" ;;
    *) echo "  WARNING: unverified kernel target" ;;
  esac
}

wr(){
  [ -n "$SM" ] || { echo "skip set_mcr: priv_driver_set_mcr symbol not found"; return 1; }
  CMD="set_mcr $1 $2"
  rmmod monx 2>/dev/null
  if ! insmod monx.ko ifname=$IFACE "a1=$SM" "c1=$CMD" 2>/dev/null; then
    echo "monx insmod failed for: $CMD"
    dmesg | tail -10
    rmmod monx 2>/dev/null
    return 1
  fi
  rmmod monx 2>/dev/null
  return 0
}

CLEANED=0
cleanup(){ [ "$CLEANED" = 1 ] && return; CLEANED=1; if [ "${ALLOW_RFCR_WRITE:-0}" = "1" ]; then wr 0x820f5000 0x000cef1b || true; fi; rmmod monx4 2>/dev/null; rm -f /data/local/tmp/monx_capture.pid; }
trap 'cleanup; echo "stopped"; exit 0' INT TERM HUP
trap cleanup EXIT

CH=$(iw dev $IFACE info 2>/dev/null | awk '/channel/{print $2}')
LINK=$(iw dev $IFACE link 2>/dev/null | head -1)
BSSID=$(iw dev $IFACE link 2>/dev/null | awk '/Connected to/{print $3}')
echo "kernel: $(uname -r)"
echo "version: $(cat /proc/version 2>/dev/null)"
echo "link:  $LINK"
[ -n "$BSSID" ] && echo "bssid: $BSSID"
[ -n "$CH" ] && echo "channel: $CH"
echo "symbols: priv_driver_set_mcr=${SM:-missing} register_kprobe=${RA:-missing} unregister_kprobe=${UA:-missing}"
check_mod monx.ko
check_mod monx4.ko

case "$LINK" in
  *"Not connected"*) echo "WARNING: not associated; connect to an AP on the target channel first." ;;
esac
case "$CH" in
  ''|1|2|3|4|5|6|7|8|9|10|11|12|13|14) ;;
  *) echo "WARNING: channel $CH is 5 GHz; foreign data-lock needs band-1 RFCR (not mapped)." ;;
esac

[ -n "$RA" ] || fail "register_kprobe not found in kallsyms (kprobes unavailable?)"
[ -n "$UA" ] || echo "WARNING: unregister_kprobe not found; unload may be unsafe"
[ -n "$SM" ] || fail "priv_driver_set_mcr not found in kallsyms; cannot open RX filter safely"

rmmod monx4 2>/dev/null
dmesg -c >/dev/null 2>&1
insmod monx4.ko "ra=$RA" "ua=$UA" || { echo "monx4 insmod fail"; dmesg | tail -40; exit 1; }
sleep 1
DM=$(dmesg | tail -60)
echo "$DM" | grep -q 'MONX4 v2' || { echo "monx4 loaded but no MONX4 banner; aborting"; echo "$DM" | tail -20; rmmod monx4 2>/dev/null; exit 1; }
PROBES=$(echo "$DM" | sed -n 's/.*MONX4 v2: probes=\([0-9]*\).*//p' | tail -1)
echo "monx4: probes=${PROBES:-unknown}"
[ "${PROBES:-0}" -ge 1 ] 2>/dev/null || { echo "WARNING: no kprobes attached; RX hook symbols may not match this kernel/driver"; rmmod monx4 2>/dev/null; exit 1; }

if [ "${ALLOW_RFCR_WRITE:-0}" = "1" ]; then
  wr 0x820f5000 0x0000e00b || { echo "RFCR write failed; aborting before capture"; rmmod monx4 2>/dev/null; exit 1; }
  echo "RFCR opened (band0)."
else
  echo "SAFE MODE: RFCR write skipped (set ALLOW_RFCR_WRITE=1 to enable)."
  echo "This avoids the risky register write on unverified 5.10 kernels."
  echo "monx4 is loaded and probes attached; capture will only see frames driver already passes up."
fi
: > monx4_cap.bin

echo "capturing ${SEC}s -> /data/local/tmp/monx4_cap.bin"
echo "now make another client (re)connect to the target AP on this channel"
echo "(toggle its Wi-Fi / power-cycle it). PMKID needs only its M1."

if [ "$SEC" = "0" ]; then
  end=$(( $(date +%s) + 86400 ))
else
  end=$(( $(date +%s) + SEC ))
fi
n=0
while [ $(date +%s) -lt $end ]; do
  cat /proc/monx4 >> monx4_cap.bin 2>/dev/null
  n=$((n + 1))
  if [ "${ALLOW_RFCR_WRITE:-0}" = "1" ] && [ $((n % 5)) -eq 0 ]; then wr 0x820f5000 0x0000e00b || true; fi
  sleep 0.2
done

cleanup
echo "done: $(wc -c < monx4_cap.bin) bytes"
dmesg | grep 'MONX4 captured' | tail -1
echo "pull: adb pull /data/local/tmp/monx4_cap.bin"
echo "then: python3 scripts/eapol_extract.py monx4_cap.bin"
