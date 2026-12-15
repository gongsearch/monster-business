package monster.mycontact.android.e2e

import org.bouncycastle.util.encoders.Base64

/** Base64 as the server and the web write it (standard with padding; URL-safe without). Plain JVM: unit tests too. */
object B64 {
    fun enc(bytes: ByteArray): String = Base64.toBase64String(bytes)

    fun dec(text: String): ByteArray = Base64.decode(text)

    fun url(bytes: ByteArray): String = enc(bytes).replace('+', '-').replace('/', '_').trimEnd('=')

    fun fromUrl(text: String): ByteArray {
        val s = StringBuilder(text.replace('-', '+').replace('_', '/'))
        while (s.length % 4 != 0) s.append('=')
        return dec(s.toString())
    }
}

/** Text from bytes as the web reads it (TextDecoder). */
object Utf8 {
    /**
     * UTF-8 as the WHATWG Encoding decoder (TextDecoder) reads it: each maximal invalid subpart becomes one U+FFFD.
     * Java's decoder differs there (e.g. an encoded surrogate ED A0 80 is one U+FFFD in Java, three in a browser).
     */
    fun decode(bytes: ByteArray): String {
        val out = StringBuilder(bytes.size)
        var needed = 0
        var seen = 0
        var cp = 0
        var lower = 0x80
        var upper = 0xBF
        var i = 0
        while (i < bytes.size) {
            val b = bytes[i].toInt() and 0xff
            if (needed == 0) {
                when (b) {
                    in 0x00..0x7F -> out.append(b.toChar())
                    in 0xC2..0xDF -> {
                        needed = 1
                        cp = b and 0x1F
                    }
                    in 0xE0..0xEF -> {
                        if (b == 0xE0) lower = 0xA0
                        if (b == 0xED) upper = 0x9F
                        needed = 2
                        cp = b and 0xF
                    }
                    in 0xF0..0xF4 -> {
                        if (b == 0xF0) lower = 0x90
                        if (b == 0xF4) upper = 0x8F
                        needed = 3
                        cp = b and 0x7
                    }
                    else -> out.append('\uFFFD')
                }
                i++
                continue
            }
            if (b !in lower..upper) {
                // the byte is read again as the start of the next sequence
                needed = 0
                seen = 0
                cp = 0
                lower = 0x80
                upper = 0xBF
                out.append('\uFFFD')
                continue
            }
            lower = 0x80
            upper = 0xBF
            cp = (cp shl 6) or (b and 0x3F)
            seen++
            i++
            if (seen == needed) {
                out.appendCodePoint(cp)
                needed = 0
                seen = 0
                cp = 0
            }
        }
        if (needed != 0) out.append('\uFFFD')
        return out.toString()
    }
}
