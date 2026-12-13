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
