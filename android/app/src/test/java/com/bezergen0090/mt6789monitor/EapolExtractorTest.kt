package com.bezergen0090.mt6789monitor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.zip.CRC32
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

class EapolExtractorTest {

    private val ssid = "TestNet".toByteArray(Charsets.UTF_8)
    private val pass = "password123"
    private val ap = byteArrayOf(0x02, 0x11, 0x22, 0x33, 0x44, 0x55)
    private val sta = byteArrayOf(0x02, 0x66, 0x77, 0x88.toByte(), 0x99.toByte(), 0xaa.toByte())
    private val anonce = ByteArray(32) { 0xaa.toByte() }
    private val snonce = ByteArray(32) { 0x11.toByte() }
    private val pmkid = ByteArray(16) { (0x30 + it).toByte() }

    @Test
    fun syntheticHandshakeExtractsAndVerifies() {
        val res = EapolExtractor.extract(buildCapture())
        assertEquals(1, res.pmkids)
        assertEquals(3, res.handshakes)
        assertEquals(4, res.lines.size)
        assertTrue(res.pcap.size > 24)

        val pmk = pbkdf2(pass, ssid, 4096, 32)
        val p = res.pmkidLines[0].split("*")
        assertEquals("WPA", p[0])
        assertEquals("01", p[1])
        assertEquals(hex(pmkid), p[2])
        assertEquals(hex(ap), p[3])
        assertEquals(hex(sta), p[4])
        assertEquals(hex(ssid), p[5])

        for (line in res.handshakeLines) {
            val t = line.split("*")
            assertEquals("WPA", t[0])
            assertEquals("02", t[1])
            val mic = fromHex(t[2])
            val extNonce = fromHex(t[6])
            val eapol = fromHex(t[7])
            val mp = t[8].toInt(16)

            val emb = eapol.copyOfRange(17, 49)
            val an: ByteArray
            val sn: ByteArray
            if (mp in 0..2) {
                an = extNonce
                sn = emb
            } else {
                an = emb
                sn = extNonce
            }
            val ptk = prf(pmk, an, sn, ap, sta)
            val zeroed = eapol.copyOf()
            for (i in 81 until 97) zeroed[i] = 0
            val want = hmac(ptk.copyOfRange(0, 16), zeroed).copyOfRange(0, 16)
            assertTrue("mic mismatch for MP$mp", want.contentEquals(mic))
            assertEquals(hex(ap), t[3])
            assertEquals(hex(sta), t[4])
            assertEquals(hex(ssid), t[5])
        }
    }

    private fun buildCapture(): ByteArray {
        val pmk = pbkdf2(pass, ssid, 4096, 32)
        val ptk = prf(pmk, anonce, snonce, ap, sta)
        val kck = ptk.copyOfRange(0, 16)
        val m1 = eapolKey(0x008a, 1, anonce, ByteArray(16), pmkidKde())
        val m2 = setMic(eapolKey(0x010a, 1, snonce, ByteArray(16), ByteArray(0)), kck)
        val m3 = setMic(eapolKey(0x03ca, 2, anonce, ByteArray(16), ByteArray(0)), kck)
        val m4 = setMic(eapolKey(0x030a, 2, snonce, ByteArray(16), ByteArray(0)), kck)

        val out = ByteArrayOutputStream()
        out.write(rec(beacon(), true))
        out.write(rec(dataFrame(m1, tods = false, fromds = true, seq = 1), true))
        out.write(rec(dataFrame(m2, tods = true, fromds = false, seq = 2), true))
        out.write(rec(dataFrame(m3, tods = false, fromds = true, seq = 3), false))
        out.write(rec(dataFrame(m4, tods = true, fromds = false, seq = 4), true))
        return out.toByteArray()
    }

    private fun pmkidKde(): ByteArray {
        val out = ByteArray(22)
        out[0] = 0xdd.toByte()
        out[1] = 0x14
        out[2] = 0x00
        out[3] = 0x0f
        out[4] = 0xac.toByte()
        out[5] = 0x04
        pmkid.copyInto(out, 6)
        return out
    }

    private fun eapolKey(
        keyInfo: Int,
        replay: Long,
        nonce: ByteArray,
        mic: ByteArray,
        keyData: ByteArray,
    ): ByteArray {
        val bodyLen = 95 + keyData.size
        val body = ByteArray(bodyLen)
        body[0] = 2
        body[1] = ((keyInfo ushr 8) and 0xff).toByte()
        body[2] = (keyInfo and 0xff).toByte()
        for (i in 0 until 8) body[5 + i] = ((replay ushr (8 * (7 - i))) and 0xff).toByte()
        nonce.copyInto(body, 13)
        mic.copyInto(body, 77)
        body[93] = ((keyData.size ushr 8) and 0xff).toByte()
        body[94] = (keyData.size and 0xff).toByte()
        keyData.copyInto(body, 95)
        val out = ByteArray(4 + body.size)
        out[0] = 2
        out[1] = 3
        out[2] = ((body.size ushr 8) and 0xff).toByte()
        out[3] = (body.size and 0xff).toByte()
        body.copyInto(out, 4)
        return out
    }

    private fun setMic(eapol: ByteArray, kck: ByteArray): ByteArray {
        val out = eapol.copyOf()
        for (i in 81 until 97) out[i] = 0
        hmac(kck, out).copyOfRange(0, 16).copyInto(out, 81)
        return out
    }

    private fun beacon(): ByteArray {
        val ies = 2 + ssid.size + 3
        val b = ByteArray(36 + ies)
        b[0] = 0x80.toByte()
        b[1] = 0x00
        for (i in 4 until 10) b[i] = 0xff.toByte()
        ap.copyInto(b, 10)
        ap.copyInto(b, 16)
        b[24] = 100
        b[25] = 0
        b[26] = 0x11
        b[27] = 0x04
        var p = 36
        b[p++] = 0
        b[p++] = ssid.size.toByte()
        ssid.copyInto(b, p)
        p += ssid.size
        b[p++] = 3
        b[p++] = 1
        b[p] = 6
        return b
    }

    private fun dataFrame(eapol: ByteArray, tods: Boolean, fromds: Boolean, seq: Int): ByteArray {
        val a1 = if (fromds) sta else ap
        val a2 = if (tods) sta else ap
        val f = ByteArray(24 + 8 + eapol.size)
        f[0] = 0x08
        f[1] = ((if (tods) 1 else 0) or (if (fromds) 2 else 0)).toByte()
        a1.copyInto(f, 4)
        a2.copyInto(f, 10)
        ap.copyInto(f, 16)
        f[22] = ((seq shl 4) and 0xff).toByte()
        f[23] = (((seq shl 4) ushr 8) and 0xff).toByte()
        val llc = byteArrayOf(
            0xaa.toByte(), 0xaa.toByte(), 0x03, 0x00, 0x00, 0x00, 0x88.toByte(), 0x8e.toByte()
        )
        llc.copyInto(f, 24)
        eapol.copyInto(f, 32)
        return f
    }

    private fun rec(frame: ByteArray, fcs: Boolean): ByteArray {
        val payload = if (fcs) {
            val crc = CRC32()
            crc.update(frame)
            val f = frame.copyOf(frame.size + 4)
            le32Into(f, frame.size, crc.value)
            f
        } else {
            frame
        }
        val out = ByteArray(2 + 0x44 + payload.size)
        val len = payload.size + 0x44
        out[0] = (len and 0xff).toByte()
        out[1] = ((len ushr 8) and 0xff).toByte()
        payload.copyInto(out, 2 + 0x44)
        return out
    }

    private fun le32Into(d: ByteArray, off: Int, v: Long) {
        d[off] = (v and 0xff).toByte()
        d[off + 1] = ((v ushr 8) and 0xff).toByte()
        d[off + 2] = ((v ushr 16) and 0xff).toByte()
        d[off + 3] = ((v ushr 24) and 0xff).toByte()
    }

    private fun prf(
        pmk: ByteArray,
        anonce: ByteArray,
        snonce: ByteArray,
        ap: ByteArray,
        sta: ByteArray,
    ): ByteArray {
        val data = ByteArrayOutputStream()
        data.write(ap)
        data.write(sta)
        data.write(minOf(ap.size, sta.size))
        data.write("PTK".toByteArray())
        data.write(0)
        data.write(anonce)
        data.write(snonce)
        return prf512(pmk, data.toByteArray())
    }

    private fun prf512(key: ByteArray, data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var i = 0
        while (out.size() < 64) {
            out.write(hmac(key, byteArrayOf(0) + data + byteArrayOf(i.toByte())))
            i++
        }
        return out.toByteArray().copyOfRange(0, 64)
    }

    private fun pbkdf2(password: String, salt: ByteArray, iterations: Int, bytes: Int): ByteArray {
        val spec = PBEKeySpec(password.toCharArray(), salt, iterations, bytes * 8)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(spec).encoded
    }

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        return mac.doFinal(data)
    }

    private fun hex(d: ByteArray): String = d.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun fromHex(s: String): ByteArray = ByteArray(s.length / 2) {
        ((Character.digit(s[it * 2], 16) shl 4) or Character.digit(s[it * 2 + 1], 16)).toByte()
    }
}
