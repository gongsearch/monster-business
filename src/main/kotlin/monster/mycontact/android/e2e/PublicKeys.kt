package monster.mycontact.android.e2e

import org.json.JSONObject
import java.security.MessageDigest
import java.util.Locale

/**
 * Public OpenPGP keys and S/MIME certificates in the profile (API docs/pgp-keys-draft.md), a port of the web's
 * src/e2e/pgp.js and x509.js: the profile list pk, the checks that refuse a profile (§2), the facts shown (§3) and the
 * facts the security check reads (§8). A small OpenPGP packet reader and a small X.509/ASN.1 DER reader; signatures
 * are not verified: the values shown are hints, the fingerprint is the trust anchor. Plain JVM (shared with
 * monster-business and the proxy).
 */
object PublicKeys {
    /** The profile list of keys (not k: that is the account kind). */
    const val LIST = "pk"
    const val OPENPGP = "OpenPGP"
    const val SMIME = "SMIME"
    val TYPES = listOf(OPENPGP, SMIME)
    const val MAX = 5
    const val MAX_ARMOR = 32768
    const val MAX_PEM = 16384
    const val MAX_URL = 200
    /** The most a paste or an upload may hold before it is parsed (text characters or bytes; review K11). */
    const val MAX_INPUT = 262144
    /** User IDs and subkeys read at most (a key of thousands of tiny subkey packets stays cheap to show). */
    const val MAX_PARTS = 64

    /** Why a key or certificate is refused (the web's text keys mydata.keys.*). */
    const val PRIVATE = "private"
    const val P12 = "p12"
    const val INVALID = "invalid"
    const val MISMATCH = "mismatch"

    class KeyException(val reason: String, detail: String? = null) : IllegalArgumentException(if (detail != null) "$reason: $detail" else reason)

    private val FP = Regex("^[0-9A-F]{40}$|^[0-9A-F]{64}$")
    /** JavaScript's \\s (Unicode spaces too), as the web and the Python port. */
    private const val JS_SPACE = "\\s\\u00A0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000\\uFEFF"
    private val FP_NOISE = Regex("[$JS_SPACE:]")

    /** A fingerprint as stored: spaces (and colons) removed, upper case. */
    fun normalizeFp(v: String?): String = (v ?: "").replace(FP_NOISE, "").uppercase(Locale.ROOT)

    fun validFp(fp: String): Boolean = FP.containsMatchIn(fp)

    /** A fingerprint in groups of four, for showing. */
    fun groupFp(fp: String?): String = normalizeFp(fp).chunked(4).joinToString(" ")

    private const val HEX = "0123456789ABCDEF"

    fun hex(b: ByteArray, from: Int = 0, to: Int = b.size): String = buildString {
        for (i in from until to) {
            val x = b[i].toInt() and 0xff
            append(HEX[x shr 4]).append(HEX[x and 15])
        }
    }

    private fun sha(alg: String, vararg parts: ByteArray): ByteArray = MessageDigest.getInstance(alg).also { d -> parts.forEach { d.update(it) } }.digest()

    // ------------------------------------------------------------------ base64, armor and PEM

    private val B64_TEXT = Regex("^[A-Za-z0-9+/]*={0,2}$")
    private val WHITE = Regex("[$JS_SPACE]+")

    /** Base64 as the web's fromB64 (atob): the padding may be missing; throws KeyException. */
    fun fromB64(s: String): ByteArray {
        if (!B64_TEXT.matches(s) || s.length % 4 == 1) throw KeyException(INVALID, "base64")
        val body = s.trimEnd('=')
        val padded = body + "=".repeat((4 - body.length % 4) % 4)
        return try {
            B64.dec(padded)
        } catch (_: Exception) {
            throw KeyException(INVALID, "base64")
        }
    }

    fun toB64(b: ByteArray): String = B64.enc(b)

    /** Base64 in lines of 64 characters. */
    fun lines64(b64: String): String = b64.chunked(64).joinToString("\n")

    /** CRC-24 of the armor (RFC 4880 §6.1). */
    fun crc24(data: ByteArray): Int {
        var crc = 0xB704CE
        for (x in data) {
            crc = crc xor ((x.toInt() and 0xff) shl 16)
            repeat(8) {
                crc = crc shl 1
                if (crc and 0x1000000 != 0) crc = crc xor 0x1864CFB
            }
        }
        return crc and 0xFFFFFF
    }

    private fun crcText(b: ByteArray): String {
        val c = crc24(b)
        return toB64(byteArrayOf((c shr 16).toByte(), (c shr 8).toByte(), c.toByte()))
    }

    private const val PUBLIC = "PGP PUBLIC KEY BLOCK"

    /** The stored form: header, blank line, base64 in 64-character lines, the CRC line if wanted, footer; \n line ends. */
    fun armor(bytes: ByteArray, crc: Boolean): String =
        "-----BEGIN $PUBLIC-----\n\n" + lines64(toB64(bytes)) + "\n" + (if (crc) "=" + crcText(bytes) + "\n" else "") + "-----END $PUBLIC-----\n"

    private val PRIVATE_BLOCK = Regex("-----BEGIN PGP PRIVATE KEY BLOCK-----|-----BEGIN PGP SECRET KEY BLOCK-----")
    private val PEM_PRIVATE = Regex("-----BEGIN (?:ENCRYPTED |RSA |EC |DSA |OPENSSH |ANY )?PRIVATE KEY-----|PuTTY-User-Key-File-")
    private val ARMOR_HEADER = Regex("^[A-Za-z][A-Za-z0-9-]*: ")
    private val CRC_LINE = Regex("^=[A-Za-z0-9+/]{4}$")

    /** Whether text is a private key of any kind (OpenPGP or PEM): the private-key message is shown. */
    fun isPrivateText(text: String?): Boolean = text != null && (PRIVATE_BLOCK.containsMatchIn(text) || PEM_PRIVATE.containsMatchIn(text))

    class Dearmored(val bytes: ByteArray, val crc: Boolean)

    /** The bytes of an ASCII-armored public key block (crc: there was a CRC line). Throws KeyException. */
    fun dearmor(input: String): Dearmored {
        val text = input.replace("\r\n", "\n").replace('\r', '\n')
        if (PRIVATE_BLOCK.containsMatchIn(text)) throw KeyException(PRIVATE)
        val start = text.indexOf("-----BEGIN $PUBLIC-----")
        if (start < 0) throw KeyException(INVALID, "no armor")
        val end = text.indexOf("-----END $PUBLIC-----", start)
        if (end < 0) throw KeyException(INVALID, "no footer")
        val rows = text.substring(start, end).split('\n').drop(1).map { jsTrim(it) }
        var i = 0
        // armor headers (Version:, Comment:, …) up to the blank line; dropped
        while (i < rows.size && ARMOR_HEADER.containsMatchIn(rows[i])) i++
        val body = StringBuilder()
        var crc: String? = null
        while (i < rows.size) {
            val l = rows[i++]
            if (l.isEmpty()) continue
            if (CRC_LINE.matches(l)) crc = l.substring(1)
            else if (crc != null) throw KeyException(INVALID, "data after the CRC")
            else body.append(l)
        }
        val bytes = fromB64(body.toString())
        if (bytes.isEmpty()) throw KeyException(INVALID, "empty")
        if (crc != null && crc != crcText(bytes)) throw KeyException(INVALID, "CRC")
        return Dearmored(bytes, crc != null)
    }

    /** JavaScript's String.trim (its white space). */
    private fun jsTrim(s: String): String = s.trim { it.isWhitespace() || it == ' ' || it == '\uFEFF' }

    // ------------------------------------------------------------------ OpenPGP packets

    class Packet(val tag: Int, val body: ByteArray, val start: Int, val end: Int)

    /** Packets (old and new format headers). Throws KeyException on a broken stream. */
    fun packets(b: ByteArray): List<Packet> {
        val out = ArrayList<Packet>()
        var p = 0
        fun need(n: Long) {
            if (n < 0 || p + n > b.size) throw KeyException(INVALID, "truncated")
        }
        fun u8(): Int = b[p++].toInt() and 0xff
        while (p < b.size) {
            val start = p
            val ctb = u8()
            if (ctb and 0x80 == 0) throw KeyException(INVALID, "not a packet")
            val tag: Int
            val body = java.io.ByteArrayOutputStream()
            if (ctb and 0x40 != 0) {
                tag = ctb and 0x3f
                while (true) {
                    need(1)
                    val o = u8()
                    var partial = false
                    val len: Long = when {
                        o < 192 -> o.toLong()
                        o < 224 -> {
                            need(1)
                            (((o - 192) shl 8) + u8() + 192).toLong()
                        }
                        o == 255 -> {
                            need(4)
                            ((u8().toLong() shl 24) or (u8().toLong() shl 16) or (u8().toLong() shl 8) or u8().toLong())
                        }
                        else -> {
                            partial = true
                            1L shl (o and 0x1f)
                        }
                    }
                    need(len)
                    body.write(b, p, len.toInt())
                    p += len.toInt()
                    if (!partial) break
                }
            } else {
                tag = (ctb shr 2) and 0x0f
                val lt = ctb and 3
                val len: Long = if (lt == 3) (b.size - p).toLong() else {
                    val n = intArrayOf(1, 2, 4)[lt]
                    need(n.toLong())
                    var l = 0L
                    repeat(n) { l = l * 256 + u8() }
                    l
                }
                need(len)
                body.write(b, p, len.toInt())
                p += len.toInt()
            }
            out.add(Packet(tag, body.toByteArray(), start, p))
        }
        return out
    }

    /** A public key algorithm: the rule name (crypto-policy.json alg), a display name, post-quantum. */
    private class Alg(val alg: String, val name: String? = null, val pq: Boolean = false)

    private val ALGS = mapOf(
        1 to Alg("RSA"), 2 to Alg("RSA"), 3 to Alg("RSA"), 16 to Alg("ElGamal"), 17 to Alg("DSA"), 18 to Alg("ECDH"), 19 to Alg("ECDSA"),
        20 to Alg("ElGamal"), 22 to Alg("EdDSA"), 25 to Alg("X25519"), 26 to Alg("X448"), 27 to Alg("Ed25519"), 28 to Alg("Ed448"),
        // LibrePGP (GnuPG 2.5) Kyber composite
        8 to Alg("ML-KEM", "Kyber (ML-KEM) + ECC", true),
        // draft-ietf-openpgp-pqc
        30 to Alg("ML-DSA", "ML-DSA-65 + Ed25519", true), 31 to Alg("ML-DSA", "ML-DSA-87 + Ed448", true),
        32 to Alg("SLH-DSA", "SLH-DSA-SHAKE-128s", true), 33 to Alg("SLH-DSA", "SLH-DSA-SHAKE-128f", true), 34 to Alg("SLH-DSA", "SLH-DSA-SHAKE-256s", true),
        35 to Alg("ML-KEM", "ML-KEM-768 + X25519", true), 36 to Alg("ML-KEM", "ML-KEM-1024 + X448", true),
    )

    /** OpenPGP curve OIDs (DER content, hex) → names. */
    private val PGP_CURVES = mapOf(
        "2A8648CE3D030107" to "P-256", "2B81040022" to "P-384", "2B81040023" to "P-521", "2B8104000A" to "secp256k1",
        "2B2403030208010107" to "brainpoolP256r1", "2B240303020801010B" to "brainpoolP384r1", "2B240303020801010D" to "brainpoolP512r1",
        "2B06010401DA470F01" to "Ed25519", "2B060104019755010501" to "Curve25519", "2B656E" to "X25519", "2B656F" to "X448",
        "2B6570" to "Ed25519", "2B6571" to "Ed448",
    )

    /** Signature hash algorithms (RFC 9580 §9.5). */
    val HASHES = mapOf(1 to "MD5", 2 to "SHA1", 3 to "RIPEMD160", 8 to "SHA256", 9 to "SHA384", 10 to "SHA512", 11 to "SHA224", 12 to "SHA3-256", 14 to "SHA3-512")

    private fun u32(b: ByteArray, o: Int): Long {
        if (o < 0 || o + 4 > b.size) throw KeyException(INVALID, "truncated")
        return ((b[o].toLong() and 0xff) shl 24) or ((b[o + 1].toLong() and 0xff) shl 16) or ((b[o + 2].toLong() and 0xff) shl 8) or (b[o + 3].toLong() and 0xff)
    }

    /** An MPI: its bit count, the offset after it, its value without leading zero octets. */
    class Mpi(val bits: Int, val next: Int, val value: ByteArray)

    /**
     * An MPI at o. bits counts from the first non-zero octet, not the declared count: a modulus padded with zero octets
     * is as weak as its real length (security review K9).
     */
    fun mpi(b: ByteArray, o: Int): Mpi {
        if (o < 0 || o + 2 > b.size) throw KeyException(INVALID, "MPI")
        val declared = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff)
        val next = o + 2 + ((declared + 7) shr 3)
        if (next > b.size) throw KeyException(INVALID, "MPI")
        var i = o + 2
        while (i < next && b[i].toInt() == 0) i++
        val bits = if (i < next) (next - i) * 8 - (Integer.numberOfLeadingZeros(b[i].toInt() and 0xff) - 24) else 0
        return Mpi(bits, next, b.copyOfRange(i, next))
    }

    /** One public key or subkey: algorithm (as the rules name it), display name, bits (RSA, DSA, ElGamal), curve, post-quantum. */
    class KeyPart(val alg: String, val name: String, val bits: Int?, val curve: String?, val pq: Boolean)

    /** A key packet: body (as it enters signatures), material (offset of the algorithm's fields). */
    class KeyPacket(val version: Int, val created: Long, val algId: Int, val part: KeyPart, val fp: String, val body: ByteArray = ByteArray(0), val material: Int = 6)

    private fun algName(alg: String, bits: Int?, curve: String?): String = when {
        bits != null -> "$alg $bits"
        curve != null && curve != alg -> "$alg ($curve)"
        else -> alg
    }

    /** A key packet (tag 6 or 14). */
    fun keyPacket(body: ByteArray): KeyPacket {
        val version = if (body.isEmpty()) 0 else body[0].toInt() and 0xff
        if (version != 4 && version != 5 && version != 6) throw KeyException(INVALID, "key version $version")
        if (body.size < 6) throw KeyException(INVALID, "key packet")
        val created = u32(body, 1)
        val algId = body[5].toInt() and 0xff
        val o = if (version == 4) 6 else 10
        val info = ALGS[algId] ?: Alg("Unknown $algId")
        var bits: Int? = null
        var curve: String? = null
        when (algId) {
            1, 2, 3, 16, 17, 20 -> bits = mpi(body, o).bits
            18, 19, 22 -> {
                val n = if (o < body.size) body[o].toInt() and 0xff else 0
                if (n == 0 || n == 0xff || o + 1 + n > body.size) throw KeyException(INVALID, "curve")
                val oid = hex(body, o + 1, o + 1 + n)
                curve = PGP_CURVES[oid] ?: "OID $oid"
            }
        }
        val fp = if (version == 4) sha("SHA-1", byteArrayOf(0x99.toByte(), (body.size shr 8).toByte(), body.size.toByte()), body)
        else {
            val n = body.size
            sha("SHA-256", byteArrayOf((if (version == 6) 0x9b else 0x9a).toByte(), (n ushr 24).toByte(), (n shr 16).toByte(), (n shr 8).toByte(), n.toByte()), body)
        }
        return KeyPacket(version, created, algId, KeyPart(info.alg, info.name ?: algName(info.alg, bits, curve), bits, curve, info.pq), hex(fp), body, o)
    }

    /**
     * A signature packet: type, hash, creation time, key expiry (seconds after the key's creation), issuer; for checking
     * it: the public key algorithm, the body, the end of the hashed part, the left 16 bits of the hash, the salt (v6) and
     * where the algorithm's fields start.
     */
    class Sig(val version: Int, val body: ByteArray = ByteArray(0)) {
        var type: Int? = null
        var pubAlg: Int? = null
        var hashId: Int? = null
        var hashedEnd: Int = 0
        var left16: ByteArray = ByteArray(0)
        var salt: ByteArray? = null
        var sigStart: Int = 0
        var created: Long? = null
        var expiry: Long? = null
        var issuerFp: String? = null
        var issuerId: String? = null
        /** Signature expiration (subpacket 3, hashed): seconds after its creation; null or 0: none. */
        var sigExpiry: Long? = null
        /** Key flags (subpacket 27, hashed): the first octet; 0x02 = may sign data. null: none given. */
        var flags: Int? = null
        /** A subpacket marked critical that this client does not know (RFC 9580 §5.2.3.7: the signature is then not to be relied on). */
        var criticalUnknown: Boolean = false
        /** Embedded signatures (subpacket 32, either area): a signing subkey's back-signature is one (at most MAX_EMBEDDED kept). */
        val embedded = ArrayList<ByteArray>()
        val hash: String? get() = hashId?.let { HASHES[it] ?: "Unknown $it" }
    }

    /** Signature subpackets this client knows (RFC 9580 §5.2.3.7); a critical one outside this set makes a signature unusable. Notations (20) are not read, so a critical one counts as unknown. */
    private val KNOWN_SUBPACKETS = setOf(2, 3, 4, 5, 6, 7, 9, 11, 12, 16, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 39)
    private const val MAX_EMBEDDED = 4

    fun signaturePacket(body: ByteArray): Sig? {
        if (body.isEmpty()) return null
        val version = body[0].toInt() and 0xff
        val sig = Sig(version, body)
        fun at(i: Int): Int = if (i < body.size) body[i].toInt() and 0xff else throw KeyException(INVALID, "signature")
        if (version == 3 || version == 2) {
            if (body.size < 19 || at(1) != 5) throw KeyException(INVALID, "signature")
            sig.type = at(2)
            sig.created = u32(body, 3)
            sig.issuerId = hex(body, 7, 15)
            sig.pubAlg = at(15)
            sig.hashId = at(16)
            sig.left16 = body.copyOfRange(17, 19)
            sig.sigStart = 19
        } else if (version == 4 || version == 5 || version == 6) {
            if (body.size < 6) throw KeyException(INVALID, "signature")
            sig.type = at(1)
            sig.pubAlg = at(2)
            sig.hashId = at(3)
            val wide = version == 6
            var o = 4
            for (hashed in listOf(true, false)) {
                val len = if (wide) u32(body, o) else ((at(o) shl 8) or at(o + 1)).toLong()
                o += if (wide) 4 else 2
                val end = o + len
                if (end > body.size) throw KeyException(INVALID, "signature")
                while (o < end) {
                    var n = at(o++).toLong()
                    if (n in 192..254) n = ((n - 192) shl 8) + at(o++) + 192
                    else if (n == 255L) {
                        n = u32(body, o)
                        o += 4
                    }
                    if (n < 1 || o + n > end) throw KeyException(INVALID, "subpacket")
                    val type = at(o) and 0x7f
                    if ((at(o) and 0x80) != 0 && type !in KNOWN_SUBPACKETS) sig.criticalUnknown = true
                    val d = body.copyOfRange(o + 1, (o + n).toInt())
                    if (hashed && type == 2 && d.size == 4) sig.created = u32(d, 0)
                    if (hashed && type == 9 && d.size == 4) sig.expiry = u32(d, 0)
                    if (hashed && type == 3 && d.size == 4) sig.sigExpiry = u32(d, 0)
                    if (hashed && type == 27 && d.isNotEmpty()) sig.flags = d[0].toInt() and 0xff
                    if (type == 32 && sig.embedded.size < MAX_EMBEDDED) sig.embedded.add(d)
                    if (type == 16 && d.size == 8) sig.issuerId = hex(d)
                    if (type == 33 && d.size > 1) sig.issuerFp = hex(d, 1, d.size)
                    o += n.toInt()
                }
                if (hashed) sig.hashedEnd = o
            }
            if (o + 2 > body.size) throw KeyException(INVALID, "signature")
            sig.left16 = body.copyOfRange(o, o + 2)
            o += 2
            if (wide) {
                val n = at(o++)
                if (o + n > body.size) throw KeyException(INVALID, "signature salt")
                sig.salt = body.copyOfRange(o, o + n)
                o += n
            }
            sig.sigStart = o
        } else return null
        return sig
    }

    /** A user ID with its signatures. */
    class Uid(val text: String, val body: ByteArray, val sigs: List<Sig>)

    /** A subkey with its signatures. */
    class Sub(val key: KeyPacket, val sigs: List<Sig>)

    /** The structure of one transferable public key: the primary key, its direct signatures, user IDs and subkeys. */
    class Structure(val primary: KeyPacket, val keySigs: List<Sig>, val uids: List<Uid>, val subkeys: List<Sub>)

    /**
     * What an OpenPGP public key shows (§3) and what the rules read (§8); times in seconds since 1970. User IDs, expiry,
     * hash, subkeys and the revocation come from verified self-signatures only (PgpSignatures, security review K8),
     * checked once, when first asked for. bytes: the key's packets of the kinds a public key holds.
     */
    class PgpFacts(val structure: Structure, val bytes: ByteArray) {
        val version: Int get() = structure.primary.version
        val fp: String get() = structure.primary.fp
        val created: Long get() = structure.primary.created
        val primary: KeyPart get() = structure.primary.part
        private val verified by lazy { PgpSignatures.verify(structure) }
        val expires: Long? get() = verified.expires
        /** false: no self-signature verified, the expiry is shown as not confirmed. */
        val expiryConfirmed: Boolean get() = verified.expiryConfirmed
        val userIds: List<String> get() = verified.userIds
        val mails: List<String> get() = verified.mails
        val hash: String? get() = verified.hash
        val subkeys: List<KeyPacket> get() = verified.subkeys
        val revoked: Boolean get() = verified.revoked
        /** Some self-signature uses an algorithm or hash this client cannot check (it was ignored). */
        val unchecked: Boolean get() = verified.unchecked

        /** The primary key's algorithm and the subkeys' ones that differ, for showing. */
        val algorithm: String get() = (listOf(primary.name) + subkeys.map { it.part.name }).distinct().joinToString(" / ")
        val parts: List<KeyPart> get() = listOf(primary) + subkeys.map { it.part }
    }

    private val UID_MAIL = Regex("<([^<>$JS_SPACE]+@[^<>$JS_SPACE]+)>")
    private val BARE_MAIL = Regex("^[$JS_SPACE]*([^<>$JS_SPACE]+@[^<>$JS_SPACE]+)[$JS_SPACE]*$")

    /** The mail address in a user ID ("Name <a@b>" or a bare address), lower case; null if none. */
    fun uidMail(uid: String): String? = (UID_MAIL.find(uid) ?: BARE_MAIL.find(uid))?.groupValues?.get(1)?.lowercase(Locale.ROOT)

    /** Control characters (C0, C1, line and paragraph separators) and bidi controls: shown as U+FFFD (review K24). */
    private val UNSAFE_TEXT = Regex("[\\u0000-\\u001f\\u007f-\\u009f\\u061c\\u200e\\u200f\\u2028-\\u202e\\u2066-\\u2069]")

    fun safeText(s: String): String = UNSAFE_TEXT.replace(s, "\uFFFD")

    /** Packets a transferable public key may hold: key, user ID, user attribute, subkey, signature. Others are dropped. */
    private val KEEP = setOf(2, 6, 13, 14, 17)

    /**
     * One transferable public key (the packets of the first key, up to the next primary key). Throws KeyException:
     * private (secret key packets anywhere), invalid.
     */
    fun parseKey(bytes: ByteArray): PgpFacts {
        val all = packets(bytes)
        if (all.any { it.tag == 5 || it.tag == 7 }) throw KeyException(PRIVATE)
        if (all.isEmpty() || all[0].tag != 6) throw KeyException(INVALID, "not a public key")
        val primary = keyPacket(all[0].body)
        if (primary.version != 4 && primary.version != 6) throw KeyException(INVALID, "key version " + primary.version)
        val last = (1 until all.size).firstOrNull { all[it].tag == 6 } ?: all.size
        val own = all.subList(0, last).filter { it.tag in KEEP }
        val keySigs = ArrayList<Sig>()
        val uids = ArrayList<Uid>()
        val subkeys = ArrayList<Sub>()
        var context: MutableList<Sig>? = keySigs
        for (p in own.drop(1)) {
            when (p.tag) {
                13 -> {
                    // at most MAX_PARTS user IDs and subkeys are read (A1): signatures of the others are not needed
                    context = if (uids.size < MAX_PARTS) ArrayList<Sig>().also { uids.add(Uid(safeText(Utf8.decode(p.body)), p.body, it)) } else null
                }
                17 -> context = null // user attributes (photos): not shown, their signatures not needed
                14 -> context = if (subkeys.size < MAX_PARTS) ArrayList<Sig>().also { subkeys.add(Sub(keyPacket(p.body), it)) } else null
                2 -> {
                    val s = signaturePacket(p.body) ?: continue
                    context?.add(s)
                }
            }
        }
        val out = java.io.ByteArrayOutputStream()
        for (p in own) out.write(bytes, p.start, p.end - p.start)
        return PgpFacts(Structure(primary, keySigs, uids, subkeys), out.toByteArray())
    }

    /** A pasted or uploaded OpenPGP key: the fingerprint, the normalised armor, the facts. */
    class ReadKey(val fp: String, val ky: String, val key: PgpFacts)

    /** A pasted or uploaded OpenPGP key (text armor, or bytes: binary or armor). givenFp (optional) must match. Throws KeyException. */
    fun readOpenPgp(input: Any, givenFp: String = ""): ReadKey = try {
        readOpenPgpUnchecked(input, givenFp)
    } catch (e: KeyException) {
        throw e
    } catch (e: Exception) {
        // a broken structure the checks did not foresee is an invalid key, never a crash
        throw KeyException(INVALID, e.message)
    }

    private fun inputLength(input: Any): Int = if (input is ByteArray) input.size else input.toString().length

    private fun readOpenPgpUnchecked(input: Any, givenFp: String): ReadKey {
        if (inputLength(input) > MAX_INPUT) throw KeyException(INVALID, "too long")
        val bytes: ByteArray
        var crc = true
        if (input is ByteArray && input.isNotEmpty() && (input[0].toInt() and 0x80) != 0) bytes = input
        else if (input is ByteArray && input.isNotEmpty() && input[0].toInt() == 0x30) {
            // DER under OpenPGP: a private key or a .p12 gets its own message (review K24), anything else is no OpenPGP key
            throw KeyException(derKind(input) ?: INVALID, "DER")
        } else {
            val text = if (input is ByteArray) String(input, Charsets.UTF_8) else input.toString()
            if (isPrivateText(text)) throw KeyException(PRIVATE)
            val d = dearmor(text)
            bytes = d.bytes
            crc = d.crc
        }
        val key = parseKey(bytes)
        val fp = normalizeFp(givenFp)
        if (fp.isNotEmpty() && fp != key.fp) throw KeyException(MISMATCH)
        val ky = armor(key.bytes, crc)
        if (ky.length > MAX_ARMOR) throw KeyException(INVALID, "too long")
        return ReadKey(key.fp, ky, key)
    }

    /** The binary key of a stored armor (for vCard): the first key only, in its normal form; null if it does not parse. */
    fun keyBytes(ky: String?): ByteArray? = if (ky == null || ky.length > MAX_ARMOR) null else try {
        readOpenPgp(ky).key.bytes
    } catch (_: Exception) {
        null
    }

    /**
     * PRIVATE for DER shaped like a PKCS#8 or PKCS#1/SEC1 private key, P12 for a PKCS#12 file (also BER with indefinite
     * lengths), else null. A shape check only: such input is refused, nothing is read from it (the web's derKind).
     */
    fun derKind(b: ByteArray?): String? {
        if (b == null || b.size < 8 || b[0].toInt() != 0x30) return null
        fun at(i: Int) = if (i < b.size) b[i].toInt() and 0xff else -1
        val l = at(1)
        val o = if (l == 0x80) 2 else if (l and 0x80 != 0) 2 + (l and 0x7f) else 2
        if (at(o) != 0x02 || at(o + 1) != 1) return null
        val version = at(o + 2)
        val next = at(o + 3)
        if (version == 3 && next == 0x30) return P12
        if ((version == 0 || version == 1) && (next == 0x30 || next == 0x02 || next == 0x04)) return PRIVATE
        return null
    }

    // ------------------------------------------------------------------ ASN.1 DER and X.509

    /** One DER element: its tag, where its content starts and ends, where its header starts. */
    class Tlv(val tag: Int, val start: Int, val end: Int, val header: Int)

    private fun tlv(b: ByteArray, at: Int, limit: Int = b.size): Tlv {
        var o = at
        if (o + 2 > limit) throw KeyException(INVALID, "ASN.1")
        val tag = b[o++].toInt() and 0xff
        if (tag and 0x1f == 0x1f) throw KeyException(INVALID, "ASN.1 tag")
        var len = (b[o++].toInt() and 0xff).toLong()
        if (len and 0x80 != 0L) {
            val n = (len and 0x7f).toInt()
            if (n == 0 || n > 4 || o + n > limit) throw KeyException(INVALID, "ASN.1 length")
            len = 0
            repeat(n) { len = len * 256 + (b[o++].toInt() and 0xff) }
        }
        if (o + len > limit) throw KeyException(INVALID, "ASN.1 length")
        return Tlv(tag, o, (o + len).toInt(), at)
    }

    private fun children(b: ByteArray, el: Tlv): List<Tlv> {
        val out = ArrayList<Tlv>()
        var o = el.start
        while (o < el.end) {
            val c = tlv(b, o, el.end)
            out.add(c)
            o = c.end
        }
        return out
    }

    private fun expect(el: Tlv?, tag: Int): Tlv {
        if (el == null || el.tag != tag) throw KeyException(INVALID, "ASN.1 structure")
        return el
    }

    /** An OBJECT IDENTIFIER's dotted form. */
    private fun oid(b: ByteArray, el: Tlv?): String {
        val e = expect(el, 0x06)
        val parts = ArrayList<Long>()
        var v = 0L
        for (i in e.start until e.end) {
            v = v * 128 + (b[i].toInt() and 0x7f)
            if (b[i].toInt() and 0x80 == 0) {
                if (parts.isEmpty()) {
                    parts.add(if (v < 80) v / 40 else 2)
                    parts.add(if (v < 80) v % 40 else v - 80)
                } else parts.add(v)
                v = 0
            }
        }
        return parts.joinToString(".")
    }

    private fun latin1(b: ByteArray, from: Int, to: Int): String = String(b, from, to - from, Charsets.ISO_8859_1)

    /** A string value, with control and bidi characters shown as U+FFFD (review K24). */
    private fun str(b: ByteArray, el: Tlv): String = safeText(rawStr(b, el))

    private fun rawStr(b: ByteArray, el: Tlv): String = when (el.tag) {
        0x0c -> Utf8.decode(b.copyOfRange(el.start, el.end)) // UTF8String, decoded as TextDecoder does
        0x1e -> buildString {
            // BMPString
            var i = el.start
            while (i + 1 < el.end) {
                append((((b[i].toInt() and 0xff) shl 8) or (b[i + 1].toInt() and 0xff)).toChar())
                i += 2
            }
        }
        0x1c -> buildString {
            // UniversalString
            var i = el.start
            while (i + 3 < el.end) {
                val cp = ((b[i].toLong() and 0xff) shl 24) or ((b[i + 1].toLong() and 0xff) shl 16) or ((b[i + 2].toLong() and 0xff) shl 8) or (b[i + 3].toLong() and 0xff)
                if (cp > 0x10FFFF) throw KeyException(INVALID, "UniversalString")
                appendCodePoint(cp.toInt())
                i += 4
            }
        }
        else -> latin1(b, el.start, el.end) // PrintableString, IA5String, T61String, …
    }

    private val UTC_TIME = Regex("^(\\d{2})(\\d{2})(\\d{2})(\\d{2})(\\d{2})(\\d{2})?Z$")
    private val GENERALIZED_TIME = Regex("^(\\d{4})(\\d{2})(\\d{2})(\\d{2})(\\d{2})(\\d{2})(?:\\.\\d+)?Z$")

    /** Seconds since 1970 as JavaScript's Date.UTC gives them (fields out of range roll over). */
    private fun utc(y: Int, mo: Int, d: Int, h: Int, mi: Int, s: Int): Long =
        java.time.LocalDateTime.of(y, 1, 1, 0, 0).plusMonths((mo - 1).toLong()).plusDays((d - 1).toLong()).plusHours(h.toLong())
            .plusMinutes(mi.toLong()).plusSeconds(s.toLong()).toEpochSecond(java.time.ZoneOffset.UTC)

    private fun time(b: ByteArray, el: Tlv): Long {
        val s = latin1(b, el.start, el.end)
        if (el.tag == 0x17) UTC_TIME.find(s)?.let { m ->
            val g = m.groupValues
            val y = g[1].toInt()
            return utc(if (y < 50) 2000 + y else 1900 + y, g[2].toInt(), g[3].toInt(), g[4].toInt(), g[5].toInt(), g[6].ifEmpty { "0" }.toInt())
        }
        if (el.tag == 0x18) GENERALIZED_TIME.find(s)?.let { m ->
            val g = m.groupValues
            return utc(g[1].toInt(), g[2].toInt(), g[3].toInt(), g[4].toInt(), g[5].toInt(), g[6].toInt())
        }
        throw KeyException(INVALID, "time")
    }

    private val NAME_ATTRS = mapOf("2.5.4.3" to "CN", "2.5.4.10" to "O", "2.5.4.11" to "OU", "2.5.4.6" to "C", "1.2.840.113549.1.9.1" to "E")

    private class Name(val first: Map<String, String>, val mails: List<String>)

    /** A Name: CN, O, OU, C (the first value of each) and all mail addresses (E). */
    private fun name(b: ByteArray, el: Tlv?): Name {
        val seq = expect(el, 0x30)
        val first = HashMap<String, String>()
        val mails = ArrayList<String>()
        for (set in children(b, seq)) {
            for (atv in children(b, expect(set, 0x31))) {
                val c = children(b, expect(atv, 0x30))
                val key = NAME_ATTRS[oid(b, c.getOrNull(0))]
                val v = c.getOrNull(1)
                if (key == null || v == null) continue
                if (key == "E") mails.add(str(b, v).lowercase(Locale.ROOT))
                else if (key !in first) first[key] = str(b, v)
            }
        }
        return Name(first, mails)
    }

    private val KEY_ALGS = mapOf(
        "1.2.840.113549.1.1.1" to "RSA", "1.2.840.113549.1.1.10" to "RSA", "1.2.840.10045.2.1" to "ECDSA", "1.2.840.10040.4.1" to "DSA",
        "1.3.101.110" to "X25519", "1.3.101.111" to "X448", "1.3.101.112" to "Ed25519", "1.3.101.113" to "Ed448",
        "2.16.840.1.101.3.4.3.17" to "ML-DSA", "2.16.840.1.101.3.4.3.18" to "ML-DSA", "2.16.840.1.101.3.4.3.19" to "ML-DSA",
        "2.16.840.1.101.3.4.4.1" to "ML-KEM", "2.16.840.1.101.3.4.4.2" to "ML-KEM", "2.16.840.1.101.3.4.4.3" to "ML-KEM",
    )
    private val PQ_NAMES = mapOf(
        "2.16.840.1.101.3.4.3.17" to "ML-DSA-44", "2.16.840.1.101.3.4.3.18" to "ML-DSA-65", "2.16.840.1.101.3.4.3.19" to "ML-DSA-87",
        "2.16.840.1.101.3.4.4.1" to "ML-KEM-512", "2.16.840.1.101.3.4.4.2" to "ML-KEM-768", "2.16.840.1.101.3.4.4.3" to "ML-KEM-1024",
    )
    private val X509_CURVES = mapOf(
        "1.2.840.10045.3.1.7" to "P-256", "1.3.132.0.34" to "P-384", "1.3.132.0.35" to "P-521", "1.3.132.0.10" to "secp256k1",
        "1.3.36.3.3.2.8.1.1.7" to "brainpoolP256r1", "1.3.36.3.3.2.8.1.1.11" to "brainpoolP384r1", "1.3.36.3.3.2.8.1.1.13" to "brainpoolP512r1",
    )
    /** Signature algorithms → the hash (null: the algorithm hashes itself, e.g. Ed25519, ML-DSA). */
    private val SIG_HASH: Map<String, String?> = mapOf(
        "1.2.840.113549.1.1.2" to "MD2", "1.2.840.113549.1.1.3" to "MD4", "1.2.840.113549.1.1.4" to "MD5", "1.2.840.113549.1.1.5" to "SHA1",
        "1.2.840.113549.1.1.11" to "SHA256", "1.2.840.113549.1.1.12" to "SHA384", "1.2.840.113549.1.1.13" to "SHA512", "1.2.840.113549.1.1.14" to "SHA224",
        "1.2.840.10045.4.1" to "SHA1", "1.2.840.10045.4.3.1" to "SHA224", "1.2.840.10045.4.3.2" to "SHA256", "1.2.840.10045.4.3.3" to "SHA384",
        "1.2.840.10045.4.3.4" to "SHA512", "1.2.840.10040.4.3" to "SHA1", "2.16.840.1.101.3.4.3.2" to "SHA256",
        "1.3.101.112" to null, "1.3.101.113" to null, "2.16.840.1.101.3.4.3.17" to null, "2.16.840.1.101.3.4.3.18" to null, "2.16.840.1.101.3.4.3.19" to null,
    )
    private val HASH_OIDS = mapOf("1.2.840.113549.2.5" to "MD5", "1.3.14.3.2.26" to "SHA1", "2.16.840.1.101.3.4.2.1" to "SHA256",
        "2.16.840.1.101.3.4.2.2" to "SHA384", "2.16.840.1.101.3.4.2.3" to "SHA512", "2.16.840.1.101.3.4.2.4" to "SHA224")
    private const val RSA_PSS = "1.2.840.113549.1.1.10"
    private const val EMAIL_PROTECTION = "1.3.6.1.5.5.7.3.4"
    private const val ANY_EKU = "2.5.29.37.0"

    /** The bit length of an INTEGER's content (without its sign byte). */
    private fun intBits(b: ByteArray, el: Tlv): Int {
        var i = el.start
        while (i < el.end && b[i].toInt() == 0) i++
        if (i >= el.end) return 0
        return (el.end - i) * 8 - (Integer.numberOfLeadingZeros(b[i].toInt() and 0xff) - 24)
    }

    private fun signatureHash(b: ByteArray, algEl: Tlv?): String? {
        val c = children(b, expect(algEl, 0x30))
        val o = oid(b, c.getOrNull(0))
        if (o == RSA_PSS) {
            // RSASSA-PSS-params: [0] hashAlgorithm, default SHA-1
            val params = c.getOrNull(1)
            if (params?.tag == 0x30) {
                val first = children(b, params).getOrNull(0)
                if (first?.tag == 0xa0) return HASH_OIDS[oid(b, children(b, children(b, first)[0])[0])] ?: "Unknown"
            }
            return "SHA1"
        }
        return if (SIG_HASH.containsKey(o)) SIG_HASH[o] else "Unknown $o"
    }

    private fun publicKey(b: ByteArray, spki: Tlv?): KeyPart {
        val c = children(b, expect(spki, 0x30))
        val bitsEl = c.getOrNull(1)
        val a = children(b, expect(c.getOrNull(0), 0x30))
        val o = oid(b, a.getOrNull(0))
        val params = a.getOrNull(1)
        val alg = KEY_ALGS[o] ?: "Unknown $o"
        var name = alg
        var bits: Int? = null
        var curve: String? = null
        if (alg == "RSA") {
            val bs = expect(bitsEl, 0x03)
            val seq = tlv(b, bs.start + 1, bs.end)
            bits = intBits(b, children(b, expect(seq, 0x30))[0])
            name = "RSA $bits"
        } else if (alg == "ECDSA" && params?.tag == 0x06) {
            val co = oid(b, params)
            curve = X509_CURVES[co] ?: "OID $co"
            name = "ECDSA ($curve)"
        } else if (alg == "ECDSA" && params?.tag == 0x30) {
            // explicit curve parameters (RFC 5480 forbids them for certificates): no named curve to judge
            curve = "explicit"
            name = "ECDSA (explicit parameters)"
        } else if (alg == "DSA" && params?.tag == 0x30) {
            bits = intBits(b, children(b, params)[0])
            name = "DSA $bits"
        } else PQ_NAMES[o]?.let { name = it }
        return KeyPart(alg, name, bits, curve, alg == "ML-DSA" || alg == "ML-KEM")
    }

    /** What a certificate shows (§3) and what the rules read (§8); times in seconds since 1970. */
    class CertFacts(
        val fp: String, val subjectCn: String?, val subjectO: String?, val issuerCn: String?, val issuerO: String?, val mails: List<String>,
        val notBefore: Long, val notAfter: Long, val forMail: Boolean, val selfSigned: Boolean, val key: KeyPart, val hash: String?,
    ) {
        val validityDays: Long get() = Math.floorDiv(notAfter - notBefore, 86400L)
    }

    /** A certificate's facts from its DER. Throws KeyException(invalid). */
    fun parseCertificate(der: ByteArray): CertFacts {
        try {
            val cert = expect(tlv(der, 0), 0x30)
            if (cert.end != der.size) throw KeyException(INVALID, "trailing data")
            val top = children(der, cert)
            val fields = children(der, expect(top.getOrNull(0), 0x30))
            var i = 0
            if (fields.getOrNull(0)?.tag == 0xa0) i++ // version
            expect(fields.getOrNull(i++), 0x02) // serial
            // the signature algorithm inside the signed part must be the one outside (RFC 5280 §4.1.1.2, review K24)
            val inner = expect(fields.getOrNull(i++), 0x30)
            val outer = expect(top.getOrNull(1), 0x30)
            if (!der.copyOfRange(inner.header, inner.end).contentEquals(der.copyOfRange(outer.header, outer.end))) throw KeyException(INVALID, "signature algorithm")
            val issuerEl = fields.getOrNull(i++)
            val validity = children(der, expect(fields.getOrNull(i++), 0x30))
            val subjectEl = fields.getOrNull(i++)
            val spki = fields.getOrNull(i++)
            val ext = fields.drop(i).firstOrNull { it.tag == 0xa3 }
            val subject = name(der, subjectEl)
            val issuer = name(der, issuerEl)
            val extMails = ArrayList<String>()
            var eku: List<String>? = null
            if (ext != null) {
                val seq = children(der, ext)[0]
                for (x in children(der, expect(seq, 0x30))) {
                    val parts = children(der, expect(x, 0x30))
                    val id = oid(der, parts.getOrNull(0))
                    val value = expect(parts.last(), 0x04)
                    val inner = tlv(der, value.start, value.end)
                    if (id == "2.5.29.17") {
                        for (gn in children(der, expect(inner, 0x30))) if (gn.tag == 0x81) extMails.add(safeText(latin1(der, gn.start, gn.end)).lowercase(Locale.ROOT))
                    } else if (id == "2.5.29.37") eku = children(der, expect(inner, 0x30)).map { oid(der, it) }
                }
            }
            val notBefore = time(der, validity[0])
            val notAfter = time(der, validity[1])
            val key = publicKey(der, spki)
            val mails = extMails.ifEmpty { subject.mails }
            val e = eku
            val iss = issuerEl!!
            val sub = subjectEl!!
            return CertFacts(
                fp = hex(sha("SHA-256", der)), subjectCn = subject.first["CN"], subjectO = subject.first["O"],
                issuerCn = issuer.first["CN"], issuerO = issuer.first["O"], mails = mails.distinct(),
                notBefore = notBefore, notAfter = notAfter, forMail = e == null || EMAIL_PROTECTION in e || ANY_EKU in e,
                selfSigned = der.copyOfRange(iss.header, iss.end).contentEquals(der.copyOfRange(sub.header, sub.end)),
                key = key, hash = signatureHash(der, top.getOrNull(1)),
            )
        } catch (e: KeyException) {
            throw e
        } catch (e: Exception) {
            throw KeyException(INVALID, "certificate")
        }
    }

    /** A PKCS#12 file (PFX: SEQUENCE { INTEGER 3, ContentInfo … }). */
    fun isPfx(b: ByteArray): Boolean = try {
        val c = children(b, expect(tlv(b, 0), 0x30))
        val version = c.getOrNull(0)
        val auth = c.getOrNull(1)
        version != null && version.tag == 0x02 && version.end - version.start == 1 && b[version.start].toInt() == 3 && auth?.tag == 0x30
    } catch (_: Exception) {
        false
    }

    /**
     * DER of a private key of any kind: PKCS#12 (version 3), PKCS#8 PrivateKeyInfo (version 0/1), PKCS#1 RSA, SEC1 EC
     * and DSA private keys (all a SEQUENCE starting with a small INTEGER version; a certificate starts with a
     * SEQUENCE), or an EncryptedPrivateKeyInfo (SEQUENCE { AlgorithmIdentifier, OCTET STRING }).
     */
    fun isPrivateDer(b: ByteArray): Boolean = try {
        val top = tlv(b, 0)
        if (top.tag != 0x30) false
        else {
            val c = children(b, top)
            val first = c.getOrNull(0)
            when {
                first == null -> false
                first.tag == 0x02 && first.end - first.start == 1 && (b[first.start].toInt() and 0xff) <= 3 && c.size >= 2 -> true
                c.size == 2 && first.tag == 0x30 && c[1].tag == 0x04 && children(b, first).getOrNull(0)?.tag == 0x06 -> true
                else -> false
            }
        }
    } catch (_: Exception) {
        false
    }

    /** OpenPGP packets holding a secret key or subkey (tag 5 or 7). */
    fun isSecretPgp(b: ByteArray): Boolean = b.isNotEmpty() && (b[0].toInt() and 0x80) != 0 && try {
        packets(b).any { it.tag == 5 || it.tag == 7 }
    } catch (_: Exception) {
        false
    }

    private val B64_RUN = Regex("[A-Za-z0-9+/]{40,}={0,2}")

    /**
     * Whether text holds private key material anywhere (security review 2026-12-14 A4, A15): a private PEM or OpenPGP
     * block, or a base64 run (a vCard value, a data: URI, a pasted bare key; vCard escapes and white space between its
     * lines ignored) that decodes to a private key, a PKCS#12 file or OpenPGP secret key packets.
     */
    fun holdsPrivateKey(text: String?): Boolean {
        if (text.isNullOrEmpty()) return false
        if (isPrivateText(text)) return true
        val lines = text.replace("\\n", "\n").replace("\\r", "\n")
        if (lines.contains("-----BEGIN $PUBLIC-----")) {
            val armored = try {
                dearmor(lines).bytes
            } catch (_: KeyException) {
                null
            }
            if (armored != null && isSecretPgp(armored)) return true
        }
        val joined = lines.replace(WHITE, "")
        for (m in B64_RUN.findAll(joined)) {
            val bytes = try {
                fromB64(m.value)
            } catch (_: KeyException) {
                // a run cut in the middle of a quantum: the longest decodable prefix
                runCatching { fromB64(m.value.trimEnd('=').let { it.substring(0, it.length - it.length % 4) }) }.getOrNull()
            } ?: continue
            if (isPfx(bytes) || isPrivateDer(bytes) || isSecretPgp(bytes)) return true
        }
        return false
    }

    /** Whether pasted or uploaded input (text or file bytes) is private key material of any kind. */
    fun isPrivateInput(input: Any): Boolean {
        if (input is ByteArray) {
            if (input.isNotEmpty() && (isPfx(input) || isPrivateDer(input) || isSecretPgp(input))) return true
            return holdsPrivateKey(String(input, Charsets.UTF_8))
        }
        return holdsPrivateKey(input.toString())
    }

    private const val SIGNED_DATA = "1.2.840.113549.1.7.2"

    /** The first certificate of a PKCS#7 SignedData (ContentInfo) bundle, or null if b is none. */
    private fun firstOfPkcs7(b: ByteArray): ByteArray? = try {
        val ci = children(b, expect(tlv(b, 0), 0x30))
        if (oid(b, ci.getOrNull(0)) != SIGNED_DATA || ci.getOrNull(1)?.tag != 0xa0) null
        else {
            val sd = children(b, expect(children(b, ci[1])[0], 0x30))
            val first = sd.firstOrNull { it.tag == 0xa0 }?.let { children(b, it).firstOrNull() }
            first?.let { b.copyOfRange(it.header, it.end) }
        }
    } catch (_: Exception) {
        null
    }

    /** DER bytes from binary input: a certificate, the first one of a PKCS#7 bundle or a DER chain; PKCS#12 refused. */
    private fun fromDer(b: ByteArray): ByteArray {
        if (isPfx(b)) throw KeyException(P12)
        derKind(b)?.let { throw KeyException(it) }
        firstOfPkcs7(b)?.let { return it }
        val first = tlv(b, 0)
        return b.copyOfRange(0, first.end)
    }

    /** The first BEGIN … END block of a label (indexOf, linear: a regex with a lazy group is quadratic without an END). */
    private fun pemBlock(text: String, label: String): ByteArray? {
        val begin = "-----BEGIN $label-----"
        val start = text.indexOf(begin)
        if (start < 0) return null
        val end = text.indexOf("-----END $label-----", start + begin.length)
        if (end < 0) return null
        return fromB64(text.substring(start + begin.length, end).replace(WHITE, ""))
    }

    /** The stored form: header, base64 in 64-character lines, footer, \n line ends. */
    fun pem(der: ByteArray): String = "-----BEGIN CERTIFICATE-----\n" + lines64(toB64(der)) + "\n-----END CERTIFICATE-----\n"

    private val BARE_B64 = Regex("^[A-Za-z0-9+/]+={0,2}$")

    class ReadCert(val fp: String, val ky: String, val cert: CertFacts, val der: ByteArray)

    /**
     * A pasted or uploaded certificate (PEM text, a chain, PKCS#7, DER bytes, or bare base64). givenFp (optional) must
     * match. Throws KeyException: private, p12, invalid, mismatch.
     */
    fun readCertificate(input: Any, givenFp: String = ""): ReadCert = try {
        readCertificateUnchecked(input, givenFp)
    } catch (e: KeyException) {
        throw e
    } catch (e: Exception) {
        throw KeyException(INVALID, e.message)
    }

    private fun readCertificateUnchecked(input: Any, givenFp: String): ReadCert {
        if (inputLength(input) > MAX_INPUT) throw KeyException(INVALID, "too long")
        var der: ByteArray?
        if (input is ByteArray && input.isNotEmpty() && (input[0].toInt() and 0xff) == 0x30) der = fromDer(input)
        else {
            val text = if (input is ByteArray) String(input, Charsets.UTF_8) else input.toString()
            if (PEM_PRIVATE.containsMatchIn(text) || PRIVATE_BLOCK.containsMatchIn(text)) throw KeyException(PRIVATE)
            der = pemBlock(text, "CERTIFICATE") ?: pemBlock(text, "X509 CERTIFICATE")
            if (der == null) {
                val p7 = pemBlock(text, "PKCS7")
                if (p7 != null) der = firstOfPkcs7(p7)
                else {
                    val bare = text.replace(WHITE, "")
                    if (!BARE_B64.matches(bare)) throw KeyException(INVALID, "no certificate")
                    der = fromDer(fromB64(bare))
                }
            }
            if (der == null) throw KeyException(INVALID, "no certificate")
            if (isPfx(der)) throw KeyException(P12)
        }
        val cert = parseCertificate(der)
        val fp = normalizeFp(givenFp)
        if (fp.isNotEmpty() && fp != cert.fp) throw KeyException(MISMATCH)
        val ky = pem(der)
        if (ky.length > MAX_PEM) throw KeyException(INVALID, "too long")
        return ReadCert(cert.fp, ky, cert, der)
    }

    /** The DER of a stored PEM (the first certificate, checked), or null. */
    fun certBytes(ky: String?): ByteArray? = if (ky == null || ky.length > MAX_PEM) null else try {
        readCertificate(ky).der
    } catch (_: Exception) {
        null
    }

    // ------------------------------------------------------------------ the profile list

    // facts by stored armor: rows and cards re-render often, the key's signatures are checked once
    private val parsed = object : LinkedHashMap<String, PgpFacts>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, PgpFacts>?) = size > 200
    }

    /** Facts of a stored OpenPGP key (the first key in its armor), or null (fingerprint only, or not readable). */
    fun pgp(ky: String?): PgpFacts? {
        if (ky.isNullOrBlank() || ky.length > MAX_ARMOR) return null
        synchronized(parsed) { parsed[ky]?.let { return it } }
        val k = try {
            readOpenPgp(ky).key
        } catch (_: Exception) {
            return null
        }
        synchronized(parsed) { parsed[ky] = k }
        return k
    }

    /** Facts of a stored certificate (the first one), or null. */
    fun cert(ky: String?): CertFacts? = if (ky == null || ky.length > MAX_PEM) null else try {
        readCertificate(ky).cert
    } catch (_: Exception) {
        null
    }

    /** The bytes of a stored entry's key (binary OpenPGP or certificate DER) for export, or null when the entry is not valid (K10). */
    fun binary(e: JSONObject): ByteArray? = exportableKey(e)?.let { if (it.t == SMIME) certBytes(it.ky) else keyBytes(it.ky) }

    /** What is read at most of a pasted key (armor headers, CR LF, a chain): the stored form has its own limits. */
    private const val MAX_KEY_INPUT = 262144
    private val HTTPS = Regex("^https://", RegexOption.IGNORE_CASE)

    /**
     * A key entry checked and normalised in place (§2, the web's checkKey): fp upper case without spaces, ky in its
     * stored form, fp taken from ky when blank. Throws KeyException (reason: private, p12, invalid, mismatch).
     */
    fun checkKey(k: JSONObject) {
        if (k.opt("t") !in TYPES || (Json.str(k, "l")?.length ?: 0) > 64) throw KeyException(INVALID, "type")
        if ((Json.str(k, "fp") ?: "").contains("PRIVATE KEY")) throw KeyException(PRIVATE)
        Json.str(k, "u")?.let { u -> if (u.length > MAX_URL || !HTTPS.containsMatchIn(u) || !Contact.URL.matches(u)) throw KeyException(INVALID, "link") }
        val fp = normalizeFp(Json.str(k, "fp"))
        val ky = Json.str(k, "ky")
        if (!Json.blank(ky)) {
            if (ky!!.length > MAX_KEY_INPUT) throw KeyException(INVALID, "too long")
            val (rfp, rky) = if (k.opt("t") == SMIME) readCertificate(ky, fp).let { it.fp to it.ky } else readOpenPgp(ky, fp).let { it.fp to it.ky }
            k.put("fp", rfp)
            k.put("ky", rky)
            return
        }
        if (k.opt("t") == SMIME) throw KeyException(INVALID, "certificate missing")
        if (!validFp(fp)) throw KeyException(INVALID, "fingerprint")
        k.put("fp", fp)
        k.remove("ky")
    }

    /** The checks of the list in a profile (validate): blank entries dropped, at most 5, each one checked. False: refuse. */
    fun validKeys(p: JSONObject): Boolean {
        val kept = Json.objects(p.optJSONArray(LIST)).filter { !(Json.blank(it.opt("fp")) && Json.blank(it.opt("ky"))) }
        p.put(LIST, Json.array(kept))
        if (kept.size > MAX) return false
        for (k in kept) {
            try {
                checkKey(k)
            } catch (_: KeyException) {
                return false
            }
        }
        return true
    }

    /** Why an entry is refused (the text key under mydata.keys), or null when it is fine. */
    fun problem(e: JSONObject): String? = try {
        checkKey(Json.copy(e))
        null
    } catch (x: KeyException) {
        x.reason
    }

    // ------------------------------------------------------------------ shown

    /** A warning of §3: revoked, expired, notYetValid, notForMail, selfSigned, noMail (with its date when there is one). */
    class Warning(val key: String, val at: Long? = null)

    /**
     * The fingerprint computed from the entry's key: from ky when there is one (null when it does not read or the stored
     * fp differs: security review K1, K10, K17), else the stored fp when valid.
     */
    fun computedFp(e: JSONObject): String? {
        val ky = Json.str(e, "ky")
        val stored = normalizeFp(Json.str(e, "fp"))
        if (ky.isNullOrBlank()) return stored.takeIf { validFp(it) }
        val fp = (if (e.opt("t") == SMIME) cert(ky)?.fp else pgp(ky)?.fp) ?: return null
        return fp.takeIf { it == stored }
    }

    /** The warnings of an entry whose key reads. mails: the profile's mail addresses (null: not compared; a key without addresses: nothing to say). */
    fun warnings(e: JSONObject, mails: Collection<String>?, now: Long = System.currentTimeMillis() / 1000): List<Warning> {
        val out = ArrayList<Warning>()
        val own = mails?.map { it.trim().lowercase(Locale.ROOT) }?.toSet()
        if (e.opt("t") == SMIME) {
            val c = cert(Json.str(e, "ky")) ?: return out
            if (c.notAfter < now) out.add(Warning("expired", c.notAfter))
            if (c.notBefore > now) out.add(Warning("notYetValid", c.notBefore))
            if (!c.forMail) out.add(Warning("notForMail"))
            if (c.selfSigned) out.add(Warning("selfSigned"))
            if (own != null && c.mails.isNotEmpty() && c.mails.none { it in own }) out.add(Warning("noMail"))
        } else {
            val k = pgp(Json.str(e, "ky")) ?: return out
            if (k.revoked) out.add(Warning("revoked"))
            k.expires?.let { if (it < now) out.add(Warning("expired", it)) }
            if (own != null && k.mails.isNotEmpty() && k.mails.none { it in own }) out.add(Warning("noMail"))
        }
        return out
    }

    /** Why an entry cannot be shown: INVALID (no key reads, or no ky and no valid fp), MISMATCH (the stored fp is not the key's), or null. */
    fun entryError(e: JSONObject): String? {
        val ky = Json.str(e, "ky")
        if (ky.isNullOrBlank()) return if (validFp(normalizeFp(Json.str(e, "fp")))) null else INVALID
        val fp = (if (e.opt("t") == SMIME) cert(ky)?.fp else pgp(ky)?.fp) ?: return INVALID
        return if (normalizeFp(Json.str(e, "fp")) == fp) null else MISMATCH
    }

    /** What may be downloaded, shared or exported of an entry: its key in normal form (the first key or certificate only), with the computed fp; null when not valid. */
    class Exportable(val t: String, val fp: String, val ky: String)

    fun exportableKey(e: JSONObject): Exportable? {
        val t = e.opt("t") as? String ?: return null
        if (t !in TYPES) return null
        val ky = Json.str(e, "ky") ?: return null
        if (ky.length > (if (t == SMIME) MAX_PEM else MAX_ARMOR)) return null
        val r = try {
            if (t == SMIME) readCertificate(ky).let { it.fp to it.ky } else readOpenPgp(ky).let { it.fp to it.ky }
        } catch (_: Exception) {
            return null
        }
        if (normalizeFp(Json.str(e, "fp")) != r.first) return null
        return Exportable(t, r.first, r.second)
    }

    private val FILE_UNSAFE = Regex("[^A-Za-z0-9_-]+")

    /** A file name: <name>-<last 16 of the computed fp>.asc / .cer; only [A-Za-z0-9_-] before the extension, at most 64 (K17). */
    fun fileName(name: String?, key: Exportable?): String = fileName(name, key?.fp, key?.t)

    fun fileName(name: String?, fp: String?, t: String?): String {
        val f = (fp ?: "").replace(Regex("[^A-Za-z0-9]"), "").takeLast(16)
        val ext = if (t == SMIME) ".cer" else ".asc"
        val base = java.text.Normalizer.normalize(name ?: "key", java.text.Normalizer.Form.NFKD)
            .replace(FILE_UNSAFE, "-").trim('-')
            .take(maxOf(0, 64 - ext.length - (if (f.isNotEmpty()) f.length + 1 else 0)))
            .trimEnd('-')
        return base.ifEmpty { "key" } + (if (f.isNotEmpty()) "-$f" else "") + ext
    }
}
