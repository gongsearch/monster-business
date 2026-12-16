package monster.mycontact.android.e2e

import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.digests.MD5Digest
import org.bouncycastle.crypto.digests.RIPEMD160Digest
import org.bouncycastle.crypto.digests.SHA1Digest
import org.bouncycastle.crypto.digests.SHA224Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.Ed448PublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.Ed448Signer
import java.io.ByteArrayOutputStream
import java.math.BigInteger

/**
 * The key's own signatures (user ID certifications, subkey bindings, direct-key signatures, revocations) checked
 * (security review K8), a port of the web's verifyKey/verifySignature in src/e2e/pgp.js: only verified ones give the
 * user IDs, expiry, hash, subkeys and the revocation shown. Signatures that do not verify are ignored; those with an
 * algorithm or hash this client cannot check are ignored and make the key "unchecked". Bouncy Castle's lightweight
 * API (plain JVM and Android alike).
 *
 * Beyond the signature itself (security review M17), a certification, direct-key signature or binding counts only if
 * - it has a creation time, not before its key's creation and not in the future (TIME_SLACK each way),
 * - it has not expired (signature expiration, subpacket 3),
 * - it has no critical subpacket this client does not know (ignored, and the key is "unchecked");
 * and a subkey whose binding says it may sign data (key flag 0x02) is listed only with a valid back-signature
 * (primary key binding 0x19, embedded in the binding, made by the subkey): without one a key could list someone
 * else's signing subkey as its own. Revocations (0x20, 0x28, 0x30) are read carefully the other way round: every one
 * that verifies counts, whatever its reason (subpacket 29, "no longer used" included), times or subpackets say.
 */
object PgpSignatures {
    const val OK = "ok"
    const val BAD = "bad"
    const val UNCHECKED = "unchecked"

    /** The most self-signatures checked per key (a stored key is at most MAX_ARMOR long anyway). */
    const val MAX_CHECKS = 100

    /** Seconds a signature's creation time may lie before its key's or after now (clocks that differ). */
    const val TIME_SLACK = 86_400L

    /** Key flag (subpacket 27): the key may sign data. */
    private const val FLAG_SIGN = 0x02

    private fun digest(hashId: Int?): Digest? = when (hashId) {
        1 -> MD5Digest()
        2 -> SHA1Digest()
        3 -> RIPEMD160Digest()
        8 -> SHA256Digest()
        9 -> SHA384Digest()
        10 -> SHA512Digest()
        11 -> SHA224Digest()
        12 -> SHA3Digest(256)
        14 -> SHA3Digest(512)
        else -> null
    }

    /** The hashes WebCrypto has: the web verifies RSA and ECDSA only with these, so do we (same results everywhere). */
    private val SUBTLE_HASH = setOf(2, 8, 9, 10)

    /** v6 salt sizes (RFC 9580 §9.5). */
    private val SALT = mapOf(8 to 16, 9 to 24, 10 to 32, 11 to 16, 12 to 16, 14 to 32)
    private val EC_SIZE = mapOf("P-256" to 32, "P-384" to 48, "P-521" to 66)

    /** DigestInfo prefixes of EMSA-PKCS1-v1_5 (RFC 8017 §9.2). */
    private val DIGEST_INFO = mapOf(
        2 to "3021300906052b0e03021a05000414",
        8 to "3031300d060960864801650304020105000420",
        9 to "3041300d060960864801650304020205000430",
        10 to "3051300d060960864801650304020305000440",
    ).mapValues { (_, h) -> ByteArray(h.length / 2) { h.substring(it * 2, it * 2 + 2).toInt(16).toByte() } }

    private fun be32(n: Int) = byteArrayOf((n ushr 24).toByte(), (n shr 16).toByte(), (n shr 8).toByte(), n.toByte())

    private fun concat(vararg parts: ByteArray): ByteArray = ByteArrayOutputStream().also { o -> parts.forEach { o.write(it) } }.toByteArray()

    /** A key packet as it enters a signature's hash: 0x99 + 2-octet length (v4) or 0x9B + 4-octet length (v6). */
    fun keyHashed(k: PublicKeys.KeyPacket): ByteArray {
        val n = k.body.size
        return concat(if (k.version == 6) byteArrayOf(0x9b.toByte()) + be32(n) else byteArrayOf(0x99.toByte(), (n shr 8).toByte(), n.toByte()), k.body)
    }

    /** The octets a signature covers: salt (v6), what it is over, the hashed part, the trailer. */
    private fun signedData(sig: PublicKeys.Sig, over: ByteArray): ByteArray {
        if (sig.version == 3) return concat(over, byteArrayOf(sig.type!!.toByte()) + be32(sig.created!!.toInt()))
        val hashed = sig.body.copyOfRange(0, sig.hashedEnd)
        val trailer = byteArrayOf(sig.version.toByte(), 0xff.toByte()) + be32(hashed.size)
        return if (sig.version == 6) concat(sig.salt!!, over, hashed, trailer) else concat(over, hashed, trailer)
    }

    /** n MPIs from offset o: their values (leading zeros stripped) and the offset after them. */
    private fun mpis(b: ByteArray, o: Int, n: Int): Pair<List<ByteArray>, Int> {
        var at = o
        val out = ArrayList<ByteArray>()
        repeat(n) {
            val m = PublicKeys.mpi(b, at)
            out.add(m.value)
            at = m.next
        }
        return out to at
    }

    private fun pad(b: ByteArray, n: Int): ByteArray? = if (b.size > n) null else ByteArray(n - b.size) + b

    private fun big(b: ByteArray) = BigInteger(1, b)

    /** RSASSA-PKCS1-v1_5 (RFC 8017 §8.2.2) on public values. */
    private fun rsaVerify(n: ByteArray, e: ByteArray, s: ByteArray, hashId: Int, digest: ByteArray): Boolean {
        val k = n.size
        val padded = pad(s, k) ?: return false
        val bn = big(n)
        val bs = big(padded)
        if (bn.signum() == 0 || bs >= bn) return false
        val m = bs.modPow(big(e), bn).toByteArray().let { if (it.size > k) it.copyOfRange(it.size - k, it.size) else it }
        val em = pad(m, k) ?: return false
        val t = DIGEST_INFO.getValue(hashId) + digest
        if (k < t.size + 11) return false
        val expected = byteArrayOf(0, 1) + ByteArray(k - t.size - 3) { 0xff.toByte() } + byteArrayOf(0) + t
        return expected.contentEquals(em)
    }

    /** DSA (FIPS 186) on public values; null: sizes beyond FIPS 186-4 (L ≤ 3072, N ≤ 256), not checked. */
    private fun dsaVerify(pub: List<ByteArray>, rs: List<ByteArray>, digest: ByteArray): Boolean? {
        if (pub[0].size > 384 || pub[1].size > 32) return null
        val (p, q, g, y) = pub.map { big(it) }
        val r = big(rs[0])
        val s = big(rs[1])
        if (!(r.signum() > 0 && r < q && s.signum() > 0 && s < q && p > BigInteger.ONE && q > BigInteger.ONE)) return false
        val qBits = q.bitLength()
        var z = big(digest)
        if (digest.size * 8 > qBits) z = z.shiftRight(digest.size * 8 - qBits)
        val w = try {
            s.modInverse(q)
        } catch (_: ArithmeticException) {
            return false
        }
        val v = g.modPow(z.multiply(w).mod(q), p).multiply(y.modPow(r.multiply(w).mod(q), p)).mod(p).mod(q)
        return v == r
    }

    private fun edVerify(ed448: Boolean, pub: ByteArray, sig: ByteArray, msg: ByteArray): Boolean = try {
        if (ed448) Ed448Signer(ByteArray(0)).run {
            init(false, Ed448PublicKeyParameters(pub, 0))
            update(msg, 0, msg.size)
            verifySignature(sig)
        } else Ed25519Signer().run {
            init(false, Ed25519PublicKeyParameters(pub, 0))
            update(msg, 0, msg.size)
            verifySignature(sig)
        }
    } catch (_: Exception) {
        false
    }

    private fun ecdsaVerify(curve: String, point: ByteArray, r: ByteArray, s: ByteArray, digest: ByteArray): Boolean = try {
        val x9 = ECNamedCurveTable.getByName(curve)
        val domain = ECDomainParameters(x9)
        val q = x9.curve.decodePoint(point)
        ECDSASigner().run {
            init(false, ECPublicKeyParameters(q, domain))
            verifySignature(digest, big(r), big(s))
        }
    } catch (_: Exception) {
        false
    }

    /** Whether sig is a valid signature by the key k over the octets [over]: OK, BAD or UNCHECKED. */
    fun verifySignature(sig: PublicKeys.Sig, k: PublicKeys.KeyPacket, over: ByteArray): String {
        if (sig.version != 3 && sig.version != 4 && sig.version != 6) return UNCHECKED
        // v6 keys make v6 signatures, v4 keys v4 (or old v3) ones
        if ((k.version == 6) != (sig.version == 6)) return BAD
        if (sig.pubAlg != k.algId) return BAD
        val hashId = sig.hashId
        val d = digest(hashId) ?: return UNCHECKED
        if (sig.version == 6 && (hashId!! < 8 || SALT[hashId] != sig.salt?.size)) return BAD
        return try {
            val data = signedData(sig, over)
            d.update(data, 0, data.size)
            val digest = ByteArray(d.digestSize).also { d.doFinal(it, 0) }
            if (sig.left16.size != 2 || sig.left16[0] != digest[0] || sig.left16[1] != digest[1]) return BAD
            val kb = k.body
            val sb = sig.body
            when (k.algId) {
                1, 3 -> {
                    if (hashId !in SUBTLE_HASH) return UNCHECKED
                    val (ne) = mpis(kb, k.material, 2)
                    // up to 8192-bit moduli and 32-bit exponents: anything larger is not a real key and only costs time
                    if (ne[0].size > 1024 || ne[1].size > 4) return UNCHECKED
                    val (sv) = mpis(sb, sig.sigStart, 1)
                    if (rsaVerify(ne[0], ne[1], sv[0], hashId!!, digest)) OK else BAD
                }
                17 -> {
                    val (pub) = mpis(kb, k.material, 4)
                    val (rs) = mpis(sb, sig.sigStart, 2)
                    when (dsaVerify(pub, rs, digest)) {
                        null -> UNCHECKED
                        true -> OK
                        false -> BAD
                    }
                }
                19 -> {
                    val curve = k.part.curve
                    val size = EC_SIZE[curve]
                    if (size == null || hashId !in SUBTLE_HASH) return UNCHECKED
                    val o = k.material + 1 + (kb[k.material].toInt() and 0xff)
                    val (point) = mpis(kb, o, 1)
                    val (rs) = mpis(sb, sig.sigStart, 2)
                    val pr = pad(rs[0], size)
                    val ps = pad(rs[1], size)
                    if (pr == null || ps == null || point[0].isEmpty() || point[0][0].toInt() != 4) return BAD
                    if (ecdsaVerify(curve!!, point[0], pr, ps, digest)) OK else BAD
                }
                22 -> {
                    if (k.part.curve != "Ed25519") return UNCHECKED
                    val o = k.material + 1 + (kb[k.material].toInt() and 0xff)
                    val (point) = mpis(kb, o, 1)
                    val (rs) = mpis(sb, sig.sigStart, 2)
                    val pr = pad(rs[0], 32)
                    val ps = pad(rs[1], 32)
                    val p = point[0]
                    if (p.size != 33 || p[0].toInt() != 0x40 || pr == null || ps == null) return BAD
                    if (edVerify(false, p.copyOfRange(1, 33), pr + ps, digest)) OK else BAD
                }
                27, 28 -> {
                    val (pubLen, sigLen) = if (k.algId == 27) 32 to 64 else 57 to 114
                    if (k.material + pubLen > kb.size || sig.sigStart + sigLen > sb.size) return BAD
                    val pub = kb.copyOfRange(k.material, k.material + pubLen)
                    val raw = sb.copyOfRange(sig.sigStart, sig.sigStart + sigLen)
                    if (edVerify(k.algId == 28, pub, raw, digest)) OK else BAD
                }
                else -> UNCHECKED
            }
        } catch (_: Exception) {
            BAD
        }
    }

    /** What the verified self-signatures say (the web's verifyKey). */
    class Verified(
        val expires: Long?, val expiryConfirmed: Boolean, val userIds: List<String>, val mails: List<String>, val hash: String?,
        val subkeys: List<PublicKeys.KeyPacket>, val revoked: Boolean, val unchecked: Boolean,
    )

    private val CERTS = setOf(0x10, 0x11, 0x12, 0x13)

    /** The newest signature; for equal times the later one. */
    private fun newest(list: List<PublicKeys.Sig>): PublicKeys.Sig? = list.fold(null as PublicKeys.Sig?) { a, s -> if (a == null || (s.created ?: 0) >= (a.created ?: 0)) s else a }

    /**
     * The facts of a parsed key from its verified self-signatures only. userIds: those with a valid certification and no
     * newer valid revocation. expires: of the newest valid certification (v6: the direct-key signature);
     * expiryConfirmed false when no self-signature verified. subkeys: those with a valid binding and no valid revocation.
     * revoked: a valid key revocation. unchecked: some self-signature could not be checked (it was ignored).
     * now: seconds since 1970, for signatures that expired or are dated in the future.
     */
    fun verify(parts: PublicKeys.Structure, now: Long = System.currentTimeMillis() / 1000): Verified {
        val primary = parts.primary
        val keyId = if (primary.version == 4) primary.fp.takeLast(16) else primary.fp.take(16)
        // a signature that names another key as its issuer is a third-party one: not a self-signature
        fun other(s: PublicKeys.Sig) = if (s.issuerFp != null) s.issuerFp != primary.fp else if (s.issuerId != null) s.issuerId != keyId else false
        var unchecked = false
        var budget = MAX_CHECKS
        val pkHashed = keyHashed(primary)
        val revocations = setOf(0x20, 0x28, 0x30)
        // what a verified signature must also meet to count (M17); revocations always count. key: the one that made it
        fun usable(s: PublicKeys.Sig, key: PublicKeys.KeyPacket): Boolean {
            if (s.type in revocations) return true
            val created = s.created ?: return false
            if (created + TIME_SLACK < key.created || created > now + TIME_SLACK) return false
            val expiry = s.sigExpiry
            if (expiry != null && expiry != 0L && created + expiry <= now) return false
            if (s.criticalUnknown) {
                unchecked = true
                return false
            }
            return true
        }
        fun valid(list: List<PublicKeys.Sig>, types: Set<Int>, over: ByteArray): List<PublicKeys.Sig> {
            val out = ArrayList<PublicKeys.Sig>()
            for (s in list) {
                if (s.type !in types) continue
                if (other(s)) {
                    // a revocation by a designated revoker cannot be checked without the revoker's key
                    if (s.type == 0x20) unchecked = true
                    continue
                }
                if (budget-- <= 0) {
                    unchecked = true
                    continue
                }
                when (verifySignature(s, primary, over)) {
                    OK -> if (usable(s, primary)) out.add(s)
                    UNCHECKED -> unchecked = true
                }
            }
            return out
        }
        // a valid back-signature (0x19) by the subkey among the binding's embedded signatures
        fun backSigned(binding: PublicKeys.Sig, sub: PublicKeys.KeyPacket, over: ByteArray): Boolean {
            for (raw in binding.embedded) {
                val s = try {
                    PublicKeys.signaturePacket(raw)
                } catch (_: Exception) {
                    null
                }
                if (s == null || s.type != 0x19) continue
                if (budget-- <= 0) {
                    unchecked = true
                    return false
                }
                when (verifySignature(s, sub, over)) {
                    OK -> if (usable(s, sub)) return true
                    UNCHECKED -> unchecked = true
                }
            }
            return false
        }
        val keyLevel = valid(parts.keySigs, setOf(0x1f, 0x20), pkHashed)
        val revoked = keyLevel.any { it.type == 0x20 }
        val direct = newest(keyLevel.filter { it.type == 0x1f })
        val userIds = ArrayList<String>()
        val certs = ArrayList<PublicKeys.Sig>()
        for (u in parts.uids) {
            val over = concat(pkHashed, byteArrayOf(0xb4.toByte()) + be32(u.body.size), u.body)
            val ok = valid(u.sigs, CERTS + 0x30, over)
            val cert = newest(ok.filter { it.type in CERTS }) ?: continue
            val revocation = newest(ok.filter { it.type == 0x30 })
            if (revocation != null && (revocation.created ?: 0) >= (cert.created ?: 0)) continue
            userIds.add(u.text)
            certs.add(cert)
        }
        val bound = ArrayList<Pair<PublicKeys.KeyPacket, PublicKeys.Sig>>()
        for (sub in parts.subkeys) {
            val over = concat(pkHashed, keyHashed(sub.key))
            val ok = valid(sub.sigs, setOf(0x18, 0x28), over)
            if (ok.any { it.type == 0x28 }) continue
            // the newest binding that stands: one that lets the subkey sign needs the subkey's back-signature
            val binding = newest(ok.filter { it.type == 0x18 && ((it.flags ?: 0) and FLAG_SIGN == 0 || backSigned(it, sub.key, over)) }) ?: continue
            bound.add(sub.key to binding)
        }
        val uidSig = newest(certs)
        // v6 keys keep their expiry on the direct-key signature only (RFC 9580 §5.2.3.7): without one nothing confirms
        // it, whatever a user ID certification says (security review 2026-12-15, W16); else the newest certification
        val source = if (primary.version == 6) direct else uidSig ?: direct
        val hashSig = newest(certs + listOfNotNull(direct)) ?: newest(bound.map { it.second })
        val expiry = source?.expiry
        return Verified(
            expires = if (expiry != null && expiry != 0L) primary.created + expiry else null,
            expiryConfirmed = source != null,
            userIds = userIds,
            mails = userIds.mapNotNull { PublicKeys.uidMail(it) }.distinct(),
            hash = hashSig?.hash,
            subkeys = bound.map { it.first },
            revoked = revoked,
            unchecked = unchecked,
        )
    }
}
