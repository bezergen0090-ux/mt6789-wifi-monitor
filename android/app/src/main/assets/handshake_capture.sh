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

echo 0 > /proc/sys/kernel/kptr_restrict
SM=0x$(awk '$3=="priv_driver_set_mcr"{print $1}' /proc/kallsyms)
RA=0x$(awk '$3=="register_kprobe"{print $1}' /proc/kallsyms)
UA=0x$(awk '$3=="unregister_kprobe"{print $1}' /proc/kallsyms)
wr(){ CMD="set_mcr $1 $2"; rmmod monx 2>/dev/null; insmod monx.ko ifname=$IFACE a1=$SM c1="\"$CMD\""; RC=$?; rmmod monx 2>/dev/null; if [ $RC -ne 0 ]; then echo "monx insmod fail ($RC)"; dmesg | tail -15; fi; return $RC; }
CLEANED=0
cleanup(){ [ "$CLEANED" = 1 ] && return; CLEANED=1; wr 0x820f5000 0x000cef1b; rmmod monx4 2>/dev/null; rm -f /data/local/tmp/monx_capture.pid; }
trap 'cleanup; echo "stopped"; exit 0' INT TERM HUP
trap cleanup EXIT

CH=$(iw dev $IFACE info 2>/dev/null | awk '/channel/{print $2}')
LINK=$(iw dev $IFACE link 2>/dev/null | head -1)
BSSID=$(iw dev $IFACE link 2>/dev/null | awk '/Connected to/{print $3}')
echo "kernel: $(uname -r)"
echo "link:  $LINK"
[ -n "$BSSID" ] && echo "bssid: $BSSID"
[ -n "$CH" ] && echo "channel: $CH"
case "$LINK" in
  *"Not connected"*) echo "WARNING: not associated; connect to an AP on the target channel first." ;;
esac
case "$CH" in
  ''|1|2|3|4|5|6|7|8|9|10|11|12|13|14) ;;
  *) echo "WARNING: channel $CH is 5 GHz; foreign data-lock needs band-1 RFCR (not mapped)." ;;
esac

rmmod monx4 2>/dev/null
insmod monx4.ko ra=$RA ua=$UA || { echo "monx4 insmod fail"; dmesg | tail -25; exit 1; }
wr 0x820f5000 0x0000e00b || { echo "RFCR open failed"; exit 1; }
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
  if [ $((n % 5)) -eq 0 ]; then wr 0x820f5000 0x0000e00b; fi
  sleep 0.2
done

cleanup
echo "done: $(wc -c < monx4_cap.bin) bytes"
dmesg | grep 'MONX4 captured' | tail -1
echo "pull: adb pull /data/local/tmp/monx4_cap.bin"
echo "then: python3 scripts/eapol_extract.py monx4_cap.bin"
