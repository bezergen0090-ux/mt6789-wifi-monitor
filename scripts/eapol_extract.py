#!/usr/bin/env python3
"""Extract WPA/WPA2 4-way handshakes (and PMKIDs) from a monx4 capture.

Input:  monx4_cap.bin  (raw <u16 len><connac RXD/RXV + 802.11 frame> records)
        or a radiotap/802.11 pcap already produced by wrap_pcap.py.
Output: <prefix>.eapol.pcap   EAPOL + beacon frames, opens in Wireshark
        <prefix>.22000        hashcat -m 22000 lines (WPA*01 / WPA*02)

Usage:
  python3 eapol_extract.py monx4_cap.bin
  python3 eapol_extract.py monx4_cap.bin --ssid "MyNet" --out handshake
  python3 eapol_extract.py capture.pcap --bssid aa:bb:cc:dd:ee:ff

The raw stream is what scripts/mon_capture.sh / handshake_capture.sh pull off
the phone. A full 4-way handshake needs the client's own EAPOL frames: on the
internal radio (RX path only) that means capturing another client while it
(re)connects on the tuned channel. PMKID (WPA*01) needs only message 1.
"""
import argparse
import struct
import sys
import zlib
from collections import defaultdict


LLC_EAPOL = b'\xaa\xaa\x03\x00\x00\x00\x88\x8e'
PCAP_MAGICS = {
    b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>',
    b'\x4d\x3c\xb2\xa1': '<', b'\xa1\xb2\x3c\x4d': '>',
}


def mac(b):
    return b.hex()


def http_mac(b):
    return ':'.join('%02x' % x for x in b)


def strip_fcs(frame):
    if len(frame) >= 5:
        fcs = struct.unpack_from('<I', frame, len(frame) - 4)[0]
        if (zlib.crc32(frame[:-4]) & 0xffffffff) == fcs:
            return frame[:-4]
    return frame


def data_hlen(fc0, fc1):
    sub = (fc0 >> 4) & 0xf
    hlen = 24
    if (fc1 & 0x03) == 0x03:
        hlen += 6
    if sub & 0x08:
        hlen += 2
        if fc1 & 0x80:
            hlen += 4
    return hlen


def locate_eapol(rec):
    best = None
    start = 0
    while True:
        llc = rec.find(LLC_EAPOL, start)
        if llc < 0:
            break
        start = llc + 1
        for hlen in range(24, 38):
            o = llc - hlen
            if o < 0:
                continue
            fc0 = rec[o]
            fc1 = rec[o + 1]
            if fc0 & 0x03:
                continue
            if ((fc0 >> 2) & 0x03) != 2:
                continue
            if data_hlen(fc0, fc1) != hlen:
                continue
            e = llc + 8
            if e + 4 > len(rec):
                continue
            typ = rec[e + 1]
            elen = (rec[e + 2] << 8) | rec[e + 3]
            if typ != 3:
                continue
            end = e + 4 + elen
            if end > len(rec):
                continue
            tail = len(rec) - end
            if tail < 0 or tail > 8:
                continue
            cand = (tail, o, llc, end)
            if best is None or cand < best:
                best = cand
    if best is None:
        return None
    _, o, llc, end = best
    return o, llc, end


def parse_ies(buf, start, end):
    ssid = None
    chan = None
    p = start
    while p + 2 <= end:
        t = buf[p]
        ln = buf[p + 1]
        if p + 2 + ln > end:
            return None
        if t == 0 and ssid is None:
            ssid = buf[p + 2:p + 2 + ln]
        elif t == 3 and ln >= 1 and chan is None:
            chan = buf[p + 2]
        p += 2 + ln
    if p != end:
        return None
    return ssid, chan


def locate_beacon(rec):
    L = len(rec)
    for o in range(0, L - 36):
        fc0 = rec[o]
        if fc0 not in (0x80, 0x50) or rec[o + 1] != 0x00:
            continue
        if o + 36 > L:
            break
        a1 = rec[o + 4:o + 10]
        a2 = rec[o + 10:o + 16]
        a3 = rec[o + 16:o + 22]
        if a2 != a3 or (a2[0] & 1) or a2 == b'\x00' * 6 or a2 == b'\xff' * 6:
            continue
        for tail in (0, 4):
            end = L - tail
            if end <= o + 36:
                continue
            r = parse_ies(rec, o + 36, end)
            if r is None:
                continue
            ssid, chan = r
            if ssid is None:
                continue
            return o, end, a2, ssid, chan
    return None


def parse_key(eapol):
    if len(eapol) < 4 + 95:
        return None
    typ = eapol[1]
    blen = (eapol[2] << 8) | eapol[3]
    if typ != 3 or len(eapol) < 4 + blen or blen < 95:
        return None
    body = eapol[4:4 + blen]
    keyinfo = (body[1] << 8) | body[2]
    if not (keyinfo & 0x0008):
        return None
    install = bool(keyinfo & 0x0040)
    ack = bool(keyinfo & 0x0080)
    hm = bool(keyinfo & 0x0100)
    secure = bool(keyinfo & 0x0200)
    if ack and not hm and not install:
        msg = 1
    elif not ack and hm and not install and not secure:
        msg = 2
    elif ack and hm and install:
        msg = 3
    elif not ack and hm and secure and not install:
        msg = 4
    else:
        return None
    kdlen = (body[93] << 8) | body[94]
    keydata = body[95:95 + kdlen] if 95 + kdlen <= len(body) else b''
    return {
        'msg': msg,
        'keyinfo': keyinfo,
        'replay': int.from_bytes(body[5:13], 'big'),
        'nonce': body[13:45],
        'mic': body[77:93],
        'keydata': keydata,
        'eapol': eapol,
    }


def find_pmkid(keydata):
    i = 0
    while i + 22 <= len(keydata):
        if keydata[i] == 0xdd and keydata[i + 1] == 0x14 and \
                keydata[i + 2:i + 6] == b'\x00\x0f\xac\x04':
            return keydata[i + 6:i + 22]
        i += 1
    return None


def read_pcap(data):
    fmag = data[:4]
    if fmag not in PCAP_MAGICS:
        return None
    endian = PCAP_MAGICS[fmag]
    if len(data) < 24:
        return []
    _, _, _, _, _, _, network = struct.unpack_from(endian + 'IHHiIII', data, 0)
    frames = []
    i = 24
    while i + 16 <= len(data):
        ts_sec, ts_usec, incl, orig = struct.unpack_from(endian + 'IIII', data, i)
        i += 16
        if i + incl > len(data):
            break
        pkt = data[i:i + incl]
        i += incl
        if network == 127:
            if len(pkt) < 8:
                continue
            rtlen = struct.unpack_from('<H', pkt, 2)[0]
            if rtlen < 8 or rtlen > len(pkt):
                continue
            pkt = pkt[rtlen:]
        elif network != 105:
            raise SystemExit('unsupported pcap linktype %d (need 105/127)' % network)
        frames.append((ts_sec, ts_usec, pkt))
    return frames


def read_raw(data):
    frames = []
    i = 0
    while i + 2 <= len(data):
        ln = struct.unpack_from('<H', data, i)[0]
        i += 2
        if ln < 24 or i + ln > len(data):
            break
        frames.append((0, 0, data[i:i + ln]))
        i += ln
    return frames


def load(path):
    data = open(path, 'rb').read()
    if data[:4] == b'\x0a\x0d\x0d\x0a':
        raise SystemExit('pcapng input is not supported; use pcap or the raw monx4 dump')
    pc = read_pcap(data)
    if pc is not None:
        return pc, True
    return read_raw(data), False


def main():
    ap = argparse.ArgumentParser(description='Extract WPA handshakes/PMKIDs from a monx4 capture.')
    ap.add_argument('capture', help='monx4_cap.bin or radiotap/802.11 pcap')
    ap.add_argument('--ssid', default=None, help='SSID override as UTF-8 (when no beacon was captured)')
    ap.add_argument('--ssid-hex', default=None, help='SSID override as raw hex bytes (for non-UTF-8 SSIDs)')
    ap.add_argument('--bssid', default=None, help='only use this AP BSSID (aa:bb:cc:dd:ee:ff)')
    ap.add_argument('--out', default=None, help='output prefix (default: input path without extension)')
    ap.add_argument('-v', '--verbose', action='store_true')
    args = ap.parse_args()

    frames, is_pcap = load(args.capture)
    if not frames:
        raise SystemExit('no frames in %s' % args.capture)

    ssid_override = None
    if args.ssid is not None:
        ssid_override = args.ssid.encode('utf-8')
    if args.ssid_hex is not None:
        ssid_override = bytes.fromhex(args.ssid_hex.replace(':', ''))

    bssid_filter = None
    if args.bssid is not None:
        bssid_filter = bytes.fromhex(args.bssid.replace(':', ''))

    bssid_ssid = {}
    keys = []
    interesting = []
    for idx, (ts_sec, ts_usec, rec) in enumerate(frames):
        b = locate_beacon(rec)
        if b is not None:
            o, end, bssid, ssid, chan = b
            if bssid_filter is not None and bssid != bssid_filter:
                continue
            if ssid:
                bssid_ssid.setdefault(bssid, ssid)
            if args.verbose:
                print('beacon ap=%s ssid=%r ch=%s'
                      % (http_mac(bssid), ssid, chan), file=sys.stderr)
            interesting.append((idx, strip_fcs(rec[o:end])))
            continue
        e = locate_eapol(rec)
        if e is None:
            continue
        o, llc, end = e
        fc0 = rec[o]
        fc1 = rec[o + 1]
        tods = fc1 & 0x01
        fromds = fc1 & 0x02
        a1 = rec[o + 4:o + 10]
        a2 = rec[o + 10:o + 16]
        if fromds and not tods:
            ap_mac = a2
            sta = a1
        elif tods and not fromds:
            ap_mac = a1
            sta = a2
        else:
            continue
        if bssid_filter is not None and ap_mac != bssid_filter:
            continue
        k = parse_key(rec[llc + 8:end])
        if k is None:
            continue
        if (k['msg'] in (1, 3) and not (fromds and not tods)) or \
                (k['msg'] in (2, 4) and not (tods and not fromds)):
            if args.verbose:
                print('skip msg %d with unexpected direction ap=%s sta=%s'
                      % (k['msg'], http_mac(ap_mac), http_mac(sta)), file=sys.stderr)
            continue
        if args.verbose:
            print('key msg=%d replay=%d ap=%s sta=%s nonce=%s mic=%s'
                  % (k['msg'], k['replay'], http_mac(ap_mac), http_mac(sta),
                     k['nonce'].hex()[:8], k['mic'].hex()[:8]), file=sys.stderr)
        k.update({'ap': ap_mac, 'sta': sta, 'idx': idx})
        keys.append(k)
        interesting.append((idx, strip_fcs(rec[o:end])))

    by = defaultdict(lambda: defaultdict(list))
    for k in keys:
        by[(k['ap'], k['sta'])][k['msg']].append(k)

    lines = []
    pmkids = []
    seen = set()
    seen_ident = set()
    skipped_no_ssid = 0

    def ssid_for(ap_mac):
        if ssid_override is not None:
            return ssid_override
        return bssid_ssid.get(ap_mac)

    def add_eapol(ap_mac, sta, src, ext_nonce, mp):
        nonlocal skipped_no_ssid
        if not any(ext_nonce) or not any(src['nonce']) or not any(src['mic']):
            return
        ssid = ssid_for(ap_mac)
        if ssid is None:
            skipped_no_ssid += 1
            return
        ident = (src['mic'].hex(), mac(ap_mac), mac(sta), ssid.hex(),
                 ext_nonce.hex(), src['eapol'].hex())
        if ident in seen_ident:
            return
        seen_ident.add(ident)
        line = 'WPA*02*%s*%s*%s*%s*%s*%s*%02x' % (
            src['mic'].hex(), mac(ap_mac), mac(sta), ssid.hex(),
            ext_nonce.hex(), src['eapol'].hex(), mp)
        if line not in seen:
            seen.add(line)
            lines.append(line)

    for (ap_mac, sta), msgs in sorted(by.items()):
        for m2 in msgs[2]:
            for m1 in msgs[1]:
                if m1['replay'] == m2['replay']:
                    add_eapol(ap_mac, sta, m2, m1['nonce'], 0)
            for m3 in msgs[3]:
                if m3['replay'] == m2['replay'] + 1:
                    add_eapol(ap_mac, sta, m2, m3['nonce'], 2)
        for m3 in msgs[3]:
            for m2 in msgs[2]:
                if m3['replay'] == m2['replay'] + 1:
                    add_eapol(ap_mac, sta, m3, m2['nonce'], 3)
            for m4 in msgs[4]:
                if m3['replay'] == m4['replay']:
                    add_eapol(ap_mac, sta, m3, m4['nonce'], 4)
        for m4 in msgs[4]:
            for m1 in msgs[1]:
                if m1['replay'] + 1 == m4['replay']:
                    add_eapol(ap_mac, sta, m4, m1['nonce'], 1)
            for m3 in msgs[3]:
                if m3['replay'] == m4['replay']:
                    add_eapol(ap_mac, sta, m4, m3['nonce'], 5)

    for k in keys:
        if k['msg'] != 1:
            continue
        pmkid = find_pmkid(k['keydata'])
        if pmkid is None:
            continue
        ssid = ssid_for(k['ap'])
        if ssid is None:
            continue
        line = 'WPA*01*%s*%s*%s*%s***' % (
            pmkid.hex(), mac(k['ap']), mac(k['sta']), ssid.hex())
        if line not in seen:
            seen.add(line)
            pmkids.append(line)

    prefix = args.out
    if prefix is None:
        prefix = args.capture
        if prefix.endswith('.bin') or prefix.endswith('.pcap'):
            prefix = prefix.rsplit('.', 1)[0]

    if interesting:
        pcap_path = prefix + '.eapol.pcap'
        with open(pcap_path, 'wb') as f:
            f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 127))
            for idx, fr in interesting:
                rt = struct.pack('<BBHI', 0, 0, 8, 0)
                pkt = rt + fr
                f.write(struct.pack('<IIII', idx, 0, len(pkt), len(pkt)))
                f.write(pkt)
        print('pcap: %s (%d frames)' % (pcap_path, len(interesting)))

    hash_path = prefix + '.22000'
    if lines or pmkids:
        with open(hash_path, 'w') as f:
            for line in pmkids + lines:
                f.write(line + '\n')
        print('hashcat: %s (%d handshake, %d PMKID)' % (hash_path, len(lines), len(pmkids)))
    else:
        print('no usable handshake/PMKID found')

    print('pcap frames: %d, EAPOL keys: %d, APs with SSID: %d'
          % (len(interesting), len(keys), len(bssid_ssid)))
    if skipped_no_ssid:
        print('warning: %d handshake(s) skipped - no SSID captured; pass --ssid "SSID"'
              % skipped_no_ssid)
    if not is_pcap:
        print('tip: a full 4-way handshake needs another client to (re)connect '
              'on the tuned channel; PMKID only needs message 1.')


if __name__ == '__main__':
    main()
