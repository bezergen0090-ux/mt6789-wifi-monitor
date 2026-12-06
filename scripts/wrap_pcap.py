#!/usr/bin/env python3
# Wrap raw monx4 captures into a radiotap 802.11 pcap for Wireshark / tshark.
# Usage: python3 wrap_pcap.py monx4_cap.bin [out.pcap]
#
# The raw stream is a sequence of <u16 length><raw chip RX buffer> records.
# Each buffer holds the connac RXD/RXV followed by the 802.11 frame, so the
# frame offset varies. Clear frames and beacons are found by their LLC/SNAP or
# beacon signature. Encrypted data frames have no clear payload signature; they
# are matched at the offsets learned from the clear frames, accepted when the
# FCS checks out or when the header carries a BSSID seen in a beacon.
import struct, sys, zlib
from collections import Counter

data = open(sys.argv[1], 'rb').read()
out = sys.argv[2] if len(sys.argv) > 2 else 'capture.pcap'


def data_hlen(fc0, fc1):
    sub = (fc0 >> 4) & 0xf
    hlen = 24
    if (fc1 & 3) == 3:
        hlen += 6
    if sub & 8:
        hlen += 2
        if fc1 & 0x80:
            hlen += 4
    return hlen


def fcs_ok(rec, o):
    if o + 28 > len(rec):
        return False
    fcs = struct.unpack_from('<I', rec, len(rec) - 4)[0]
    return (zlib.crc32(rec[o:len(rec) - 4]) & 0xffffffff) == fcs


def beacon_ies_ok(rec, o, end):
    p = o + 36
    if p > end:
        return False
    ssid = False
    while p + 2 <= end:
        t = rec[p]; ln = rec[p + 1]
        if p + 2 + ln > end:
            return False
        if t == 0:
            ssid = True
        p += 2 + ln
    return p == end and ssid


def strong_hdr(rec):
    L = len(rec)
    for o in range(0x14, L - 24):
        fc0 = rec[o]
        if fc0 & 3:
            continue
        typ = (fc0 >> 2) & 3
        sub = (fc0 >> 4) & 0xf
        if typ == 0:
            a1 = rec[o+4:o+10]; a2 = rec[o+10:o+16]; a3 = rec[o+16:o+22]
            if sub in (8, 5) and a2 == a3 and not (a2[0] & 1) and \
                    a2[:3] not in (b'\x00\x00\x00', b'\xff\xff\xff'):
                for tail in (0, 4):
                    end = L - tail
                    if end > o + 36 and beacon_ies_ok(rec, o, end):
                        return o, a2
            if sub == 4 and a1 == b'\xff'*6 and not (a2[0] & 1) and \
                    a2[:3] not in (b'\x00\x00\x00', b'\xff\xff\xff'):
                return o, None
        elif typ == 2:
            hlen = data_hlen(fc0, rec[o+1])
            if o+hlen+3 <= L and rec[o+hlen:o+hlen+3] == b'\xaa\xaa\x03':
                return o, None
    return -1, None


def bssid_hit(fc1, a1, a2, a3, bssids):
    tods = fc1 & 1; fromds = fc1 & 2
    if tods and not fromds:
        return a1 in bssids
    if fromds and not tods:
        return a2 in bssids
    if not tods and not fromds:
        return a3 in bssids
    return a1 in bssids or a2 in bssids or a3 in bssids          # WDS


def fallback_hdr(rec, bssids, offsets, have_fcs):
    L = len(rec)
    for o in offsets:
        if o < 0 or o + 24 > L:
            continue
        fc0 = rec[o]; fc1 = rec[o+1]
        if fc0 & 3:
            continue
        typ = (fc0 >> 2) & 3
        if typ == 0:
            a1 = rec[o+4:o+10]; a2 = rec[o+10:o+16]; a3 = rec[o+16:o+22]
            if any(a != b'\x00'*6 for a in (a1, a2, a3)) and \
                    ((have_fcs and fcs_ok(rec, o)) or
                     (bssids and (a2 in bssids or a3 in bssids or a1 in bssids))):
                return o
        elif typ == 2:
            hlen = data_hlen(fc0, fc1)
            if o + hlen > L:
                continue
            a1 = rec[o+4:o+10]; a2 = rec[o+10:o+16]; a3 = rec[o+16:o+22]
            if not any(a != b'\x00'*6 for a in (a1, a2, a3)):
                continue
            if (have_fcs and fcs_ok(rec, o)) or (bssids and bssid_hit(fc1, a1, a2, a3, bssids)):
                return o
    return -1


recs = []; i = 0
while i + 2 <= len(data):
    l = struct.unpack_from('<H', data, i)[0]; i += 2
    if l < 24 or i + l > len(data):
        break
    recs.append(data[i:i+l]); i += l

bssids = set(); offc = Counter(); strong = []; have_fcs = False
for rec in recs:
    o, b = strong_hdr(rec)
    strong.append(o)
    if o >= 0:
        offc[o] += 1
        if b:
            bssids.add(b)
        if not have_fcs and fcs_ok(rec, o):
            have_fcs = True

preferred = offc.most_common(1)[0][0] if offc else 0x44
offsets = [preferred] + [o for o in range(0x14, 0x81) if o != preferred]
if not have_fcs:
    for rec in recs[:8]:
        if fallback_hdr(rec, set(), offsets, True) >= 0:
            have_fcs = True
            break

pc = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 127)  # pcap hdr, linktype 127 = radiotap
recs_out = []; nn = 0; skip = 0
for rec, o in zip(recs, strong):
    if o < 0:
        o = fallback_hdr(rec, bssids, offsets, have_fcs)
    if o < 0:
        skip += 1
        continue
    frame = rec[o:]
    if fcs_ok(rec, o):
        frame = frame[:-4]
    pkt = struct.pack('<BBHI', 0, 0, 8, 0) + frame            # minimal radiotap header + 802.11
    recs_out.append(struct.pack('<IIII', nn, 0, len(pkt), len(pkt)) + pkt); nn += 1
open(out, 'wb').write(pc + b''.join(recs_out))
print(f"frames in pcap: {nn} (skipped {skip}) -> {out}")
