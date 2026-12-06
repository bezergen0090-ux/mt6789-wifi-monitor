package com.bezergen0090.mt6789monitor

import java.io.ByteArrayOutputStream
import java.util.zip.CRC32

object EapolExtractor {

    data class Result(
        val pmkidLines: List<String>,
        val handshakeLines: List<String>,
        val pcap: ByteArray,
        val keyCount: Int,
        val apCount: Int,
        val capturedFrames: Int,
        val skippedNoSsid: Int,
    ) {
        val pmkids: Int get() = pmkidLines.size
        val handshakes: Int get() = handshakeLines.size
        val lines: List<String> get() = pmkidLines + handshakeLines
    }

    private val LLC_EAPOL = byteArrayOf(
        0xaa.toByte(), 0xaa.toByte(), 0x03, 0x00, 0x00, 0x00, 0x88.toByte(), 0x8e.toByte()
    )
    private val HEX = "0123456789abcdef".toCharArray()

    private data class Record(val index: Int, val bytes: ByteArray)
    private data class EapolRef(val offset: Int, val llc: Int, val end: Int)
    private data class Beacon(
        val offset: Int,
        val end: Int,
        val bssid: ByteArray,
        val ssid: ByteArray,
        val channel: Int?,
    )

    private data class Key(
        val msg: Int,
        val replay: Long,
        val nonce: ByteArray,
        val mic: ByteArray,
        val keyData: ByteArray,
        val eapol: ByteArray,
        var ap: ByteArray = ByteArray(0),
        var sta: ByteArray = ByteArray(0),
    )

    private data class ApSta(val ap: String, val sta: String)

    private fun u16le(d: ByteArray, i: Int): Int =
        (d[i].toInt() and 0xff) or ((d[i + 1].toInt() and 0xff) shl 8)

    private fun u16be(d: ByteArray, i: Int): Int =
        ((d[i].toInt() and 0xff) shl 8) or (d[i + 1].toInt() and 0xff)

    private fun u32le(d: ByteArray, i: Int): Long =
        (d[i].toLong() and 0xff) or
            ((d[i + 1].toLong() and 0xff) shl 8) or
            ((d[i + 2].toLong() and 0xff) shl 16) or
            ((d[i + 3].toLong() and 0xff) shl 24)

    private fun u64be(d: ByteArray, i: Int): Long {
        var v = 0L
        for (j in 0 until 8) v = (v shl 8) or (d[i + j].toLong() and 0xff)
        return v
    }

    private fun hex(d: ByteArray): String {
        val sb = StringBuilder(d.size * 2)
        for (b in d) {
            val v = b.toInt() and 0xff
            sb.append(HEX[v ushr 4]).append(HEX[v and 0x0f])
        }
        return sb.toString()
    }

    private fun readRaw(data: ByteArray): List<Record> {
        val out = ArrayList<Record>()
        var i = 0
        var index = 0
        while (i + 2 <= data.size) {
            val len = u16le(data, i)
            i += 2
            if (len < 24 || i + len > data.size) break
            out.add(Record(index, data.copyOfRange(i, i + len)))
            i += len
            index++
        }
        return out
    }

    private fun dataHlen(fc0: Int, fc1: Int): Int {
        val tods = fc1 and 1
        val fromds = fc1 and 2
        var h = 24
        if (tods != 0 && fromds != 0) h += 6
        val subtype = (fc0 shr 4) and 0x0f
        if ((subtype and 0x08) != 0) h += 2
        if ((fc1 and 0x80) != 0) h += 4
        return h
    }

    private fun indexOfPattern(d: ByteArray, p: ByteArray, from: Int): Int {
        val last = d.size - p.size
        var i = from
        outer@ while (i <= last) {
            for (j in p.indices) {
                if (d[i + j] != p[j]) {
                    i++
                    continue@outer
                }
            }
            return i
        }
        return -1
    }

    private fun locateEapol(rec: ByteArray): EapolRef? {
        var best: EapolRef? = null
        var bestTail = 1 shl 30
        var o = indexOfPattern(rec, LLC_EAPOL, 0)
        while (o >= 0) {
            for (hlen in 24..37) {
                val start = o - hlen
                if (start < 0) continue
                val fc0 = rec[start].toInt() and 0xff
                val fc1 = rec[start + 1].toInt() and 0xff
                if ((fc0 and 0x03) != 0) continue
                if (((fc0 shr 2) and 0x03) != 2) continue
                if (dataHlen(fc0, fc1) != hlen) continue
                val e = o + 8
                if (e + 4 > rec.size) continue
                val typ = rec[e + 1].toInt() and 0xff
                if (typ != 3) continue
                val elen = u16be(rec, e + 2)
                val end = e + 4 + elen
                if (end > rec.size) continue
                val tail = rec.size - end
                if (tail < 0 || tail > 8) continue
                if (tail < bestTail) {
                    bestTail = tail
                    best = EapolRef(start, o, end)
                }
            }
            o = indexOfPattern(rec, LLC_EAPOL, o + 1)
        }
        return best
    }

    private fun keyData(body: ByteArray): ByteArray {
        if (body.size < 95) return ByteArray(0)
        val kdlen = u16be(body, 93)
        return if (95 + kdlen <= body.size) body.copyOfRange(95, 95 + kdlen) else ByteArray(0)
    }

    private fun parseIes(buf: ByteArray, start: Int, end: Int): Pair<ByteArray, Int?>? {
        var ssid: ByteArray? = null
        var chan: Int? = null
        var p = start
        while (p + 2 <= end) {
            val typ = buf[p].toInt() and 0xff
            val len = buf[p + 1].toInt() and 0xff
            if (p + 2 + len > end) return null
            if (typ == 0 && ssid == null) ssid = buf.copyOfRange(p + 2, p + 2 + len)
            if (typ == 3 && len >= 1 && chan == null) chan = buf[p + 2].toInt() and 0xff
            p += 2 + len
        }
        if (p != end) return null
        return ssid?.let { it to chan }
    }

    private fun locateBeacon(rec: ByteArray): Beacon? {
        val l = rec.size
        val limit = l - 36
        var o = 0
        while (o <= limit) {
            val fc0 = rec[o].toInt() and 0xff
            if (fc0 == 0x80 || fc0 == 0x50) {
                val fc1 = rec[o + 1].toInt() and 0xff
                if (fc1 == 0) {
                    val a2 = rec.copyOfRange(o + 10, o + 16)
                    val a3 = rec.copyOfRange(o + 16, o + 22)
                    if (a2.contentEquals(a3) &&
                        (a2[0].toInt() and 1) == 0 &&
                        !a2.all { it == 0.toByte() } &&
                        !a2.all { it == 0xff.toByte() }
                    ) {
                        for (fcsLen in intArrayOf(0, 4)) {
                            val end = l - fcsLen
                            if (end <= o + 36) continue
                            val ies = parseIes(rec, o + 36, end) ?: continue
                            return Beacon(o, end, a2, ies.first, ies.second)
                        }
                    }
                }
            }
            o++
        }
        return null
    }

    private fun parseKey(eapol: ByteArray): Key? {
        if (eapol.size < 99) return null
        val typ = eapol[1].toInt() and 0xff
        val bodyLen = u16be(eapol, 2)
        if (typ != 3 || bodyLen < 95 || eapol.size < 4 + bodyLen) return null
        val body = eapol.copyOfRange(4, 4 + bodyLen)
        val keyInfo = u16be(body, 1)
        if ((keyInfo and 0x0008) == 0) return null
        val install = (keyInfo and 0x0040) != 0
        val ack = (keyInfo and 0x0080) != 0
        val hasMic = (keyInfo and 0x0100) != 0
        val secure = (keyInfo and 0x0200) != 0
        val msg = when {
            ack && !hasMic && !install -> 1
            !ack && hasMic && !install && !secure -> 2
            ack && hasMic && install -> 3
            !ack && hasMic && !install && secure -> 4
            else -> return null
        }
        return Key(
            msg = msg,
            replay = u64be(body, 5),
            nonce = body.copyOfRange(13, 45),
            mic = body.copyOfRange(77, 93),
            keyData = keyData(body),
            eapol = eapol.copyOf(),
        )
    }

    private fun stripFcs(frame: ByteArray): ByteArray {
        if (frame.size < 5) return frame
        val fcs = u32le(frame, frame.size - 4)
        val crc = CRC32()
        crc.update(frame, 0, frame.size - 4)
        return if ((crc.value and 0xffffffffL) == (fcs and 0xffffffffL)) {
            frame.copyOf(frame.size - 4)
        } else {
            frame
        }
    }

    private fun findPmkid(kd: ByteArray): ByteArray? {
        var i = 0
        while (i + 22 <= kd.size) {
            if (kd[i] == 0xdd.toByte() &&
                kd[i + 1] == 0x14.toByte() &&
                kd[i + 2] == 0x00.toByte() &&
                kd[i + 3] == 0x0f.toByte() &&
                kd[i + 4] == 0xac.toByte() &&
                kd[i + 5] == 0x04.toByte()
            ) {
                return kd.copyOfRange(i + 6, i + 22)
            }
            i++
        }
        return null
    }

    fun extract(
        raw: ByteArray,
        ssidOverride: ByteArray? = null,
        bssidFilter: ByteArray? = null,
    ): Result {
        val records = readRaw(raw)
        val bssidSsid = LinkedHashMap<String, ByteArray>()
        val keys = ArrayList<Key>()
        val interesting = ArrayList<ByteArray>()

        for (rec in records) {
            val b = locateBeacon(rec.bytes)
            if (b != null) {
                if (bssidFilter != null && !b.bssid.contentEquals(bssidFilter)) continue
                val key = hex(b.bssid)
                if (b.ssid.isNotEmpty() && !bssidSsid.containsKey(key)) {
                    bssidSsid[key] = b.ssid
                }
                interesting.add(stripFcs(rec.bytes.copyOfRange(b.offset, b.end)))
                continue
            }

            val ref = locateEapol(rec.bytes) ?: continue
            val eapol = rec.bytes.copyOfRange(ref.llc + 8, ref.end)
            val k = parseKey(eapol) ?: continue
            val fc1 = rec.bytes[ref.offset + 1].toInt() and 0xff
            val tods = fc1 and 1
            val fromds = fc1 and 2
            val ap: ByteArray
            val sta: ByteArray
            if (fromds != 0 && tods == 0) {
                ap = rec.bytes.copyOfRange(ref.offset + 10, ref.offset + 16)
                sta = rec.bytes.copyOfRange(ref.offset + 4, ref.offset + 10)
            } else if (tods != 0 && fromds == 0) {
                ap = rec.bytes.copyOfRange(ref.offset + 4, ref.offset + 10)
                sta = rec.bytes.copyOfRange(ref.offset + 10, ref.offset + 16)
            } else {
                continue
            }
            if (bssidFilter != null && !ap.contentEquals(bssidFilter)) continue
            val expected = if (k.msg == 1 || k.msg == 3) {
                fromds != 0 && tods == 0
            } else {
                tods != 0 && fromds == 0
            }
            if (!expected) continue
            k.ap = ap
            k.sta = sta
            keys.add(k)
            interesting.add(stripFcs(rec.bytes.copyOfRange(ref.offset, ref.end)))
        }

        val pmkidLines = ArrayList<String>()
        val handshakeLines = ArrayList<String>()
        val seen = HashSet<String>()
        val seenIdent = HashSet<String>()
        var skippedNoSsid = 0

        for (k in keys) {
            if (k.msg != 1) continue
            val pmkid = findPmkid(k.keyData) ?: continue
            val ssid = ssidOverride ?: bssidSsid[hex(k.ap)] ?: continue
            val line = "WPA*01*${hex(pmkid)}*${hex(k.ap)}*${hex(k.sta)}*${hex(ssid)}***"
            if (seen.add(line)) pmkidLines.add(line)
        }

        val groups = LinkedHashMap<ApSta, MutableMap<Int, MutableList<Key>>>()
        for (k in keys) {
            val id = ApSta(hex(k.ap), hex(k.sta))
            val byMsg = groups.getOrPut(id) { HashMap() }
            byMsg.getOrPut(k.msg) { ArrayList() }.add(k)
        }

        fun add(src: Key, extNonce: ByteArray, mp: Int) {
            if (extNonce.all { it == 0.toByte() } ||
                src.nonce.all { it == 0.toByte() } ||
                src.mic.all { it == 0.toByte() }
            ) {
                return
            }
            val ssid = ssidOverride ?: bssidSsid[hex(src.ap)]
            if (ssid == null) {
                skippedNoSsid++
                return
            }
            val ident = hex(src.mic) + hex(src.ap) + hex(src.sta) + hex(ssid) +
                hex(extNonce) + hex(src.eapol)
            if (!seenIdent.add(ident)) return
            val line = "WPA*02*${hex(src.mic)}*${hex(src.ap)}*${hex(src.sta)}*${hex(ssid)}*" +
                "${hex(extNonce)}*${hex(src.eapol)}*${mp.toString(16).padStart(2, '0')}"
            if (seen.add(line)) handshakeLines.add(line)
        }

        for ((_, byMsg) in groups) {
            val m1s = byMsg[1] ?: emptyList()
            val m2s = byMsg[2] ?: emptyList()
            val m3s = byMsg[3] ?: emptyList()
            val m4s = byMsg[4] ?: emptyList()
            for (m2 in m2s) {
                for (m1 in m1s) if (m1.replay == m2.replay) add(m2, m1.nonce, 0)
                for (m3 in m3s) if (m3.replay == m2.replay + 1) add(m2, m3.nonce, 2)
            }
            for (m3 in m3s) {
                for (m2 in m2s) if (m3.replay == m2.replay + 1) add(m3, m2.nonce, 3)
                for (m4 in m4s) if (m3.replay == m4.replay) add(m3, m4.nonce, 4)
            }
            for (m4 in m4s) {
                for (m1 in m1s) if (m1.replay + 1 == m4.replay) add(m4, m1.nonce, 1)
                for (m3 in m3s) if (m3.replay == m4.replay) add(m4, m3.nonce, 5)
            }
        }

        return Result(
            pmkidLines = pmkidLines,
            handshakeLines = handshakeLines,
            pcap = buildPcap(interesting),
            keyCount = keys.size,
            apCount = bssidSsid.size,
            capturedFrames = records.size,
            skippedNoSsid = skippedNoSsid,
        )
    }

    private fun buildPcap(frames: List<ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()

        fun le32(v: Long) {
            out.write((v and 0xff).toInt())
            out.write(((v ushr 8) and 0xff).toInt())
            out.write(((v ushr 16) and 0xff).toInt())
            out.write(((v ushr 24) and 0xff).toInt())
        }

        fun le16(v: Int) {
            out.write(v and 0xff)
            out.write((v ushr 8) and 0xff)
        }

        le32(0xa1b2c3d4L)
        le16(2)
        le16(4)
        le32(0)
        le32(0)
        le32(65535)
        le32(127)
        for (i in frames.indices) {
            val f = frames[i]
            val size = 8 + f.size
            le32(i.toLong())
            le32(0)
            le32(size.toLong())
            le32(size.toLong())
            out.write(0x00)
            out.write(0x00)
            out.write(0x08)
            out.write(0x00)
            out.write(f)
        }
        return out.toByteArray()
    }
}
