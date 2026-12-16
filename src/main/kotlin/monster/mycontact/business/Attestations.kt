package monster.mycontact.business

import monster.mycontact.android.e2e.B64
import monster.mycontact.android.e2e.Json
import monster.mycontact.android.e2e.Verify
import monster.mycontact.crypto.Identity
import org.json.JSONObject
import java.net.URI
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.util.Locale

/**
 * Checks the attestations on a customer's entries (PROTOCOL.md §6), stricter than the app's Verify.marks:
 * - the attestation key must be one of the pinned fingerprints, not just match the fingerprint the same answer gives;
 * - only version-2 statements count, and only for the account they name (`u`): a value copied with its mark from
 *   someone else's card proves nothing;
 * - a mail address also counts as level 1 through a `maildomain` attestation (an individual address at the customer's
 *   own catch-all domain, alias-mail-draft §3): its match key is the domain, and it holds for 366 days after `at`.
 *   The maildomain match key is the app's Verify.domainKey ([domainKey]).
 *
 * @param accepted the accepted key fingerprints (base64 of SHA-256 of the bundle)
 * @param clock the time a `maildomain` attestation's age is counted against (the test vectors fix it)
 */
internal class Attestations(private val fetch: (String) -> ByteArray, private val accepted: List<String>,
                            private val clock: () -> Instant = Instant::now) {
    @Volatile private var key: Identity.PublicBundle? = null
    /**
     * Checked signatures, by SHA-256 of statement and signature: at most [CACHE] entries, the least recently used go
     * (security review 2026-12-15, M9: a customer must not grow a long-running bridge's memory with made-up statements).
     */
    private val checked = object : LinkedHashMap<String, Boolean>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Boolean>?): Boolean = size > CACHE
    }

    private fun signed(bundle: Identity.PublicBundle, text: String, sg: String): Boolean {
        val id = B64.enc(java.security.MessageDigest.getInstance("SHA-256").digest("$text\n$sg".toByteArray(Charsets.UTF_8)))
        synchronized(checked) { checked[id] }?.let { return it }
        val ok = try {
            bundle.verify(CONTEXT, ByteArray(32), text.toByteArray(Charsets.UTF_8), B64.dec(sg))
        } catch (_: Exception) {
            false
        }
        synchronized(checked) { checked[id] = ok }
        return ok
    }

    /** The attestation key of GET /api/verify/key, accepted only if its fingerprint is pinned; cached. */
    fun key(): Identity.PublicBundle {
        key?.let { return it }
        val r = Json.parse(fetch("/api/verify/key"))
        val bundle = Identity.PublicBundle(B64.dec(r.getString("bundle")))
        if (B64.enc(bundle.fingerprint()) !in accepted) throw SecurityException("the attestation key is not one of the pinned keys")
        key = bundle
        return bundle
    }

    /** The highest level of the entry's valid attestations of [type] for the account [userId] (0 if none). */
    fun level(type: String, entry: JSONObject?, userId: String): Int {
        if (entry == null || type == "phone") return 0
        // the statement types that count for a field of this type: a mail address also through its domain
        val types = if (type == "mail") listOf("mail", MAILDOMAIN) else listOf(type)
        var best = 0
        for (a in Json.objects(entry.optJSONArray("vf")).take(MAX_VF)) {
            val text = Json.str(a, "st") ?: continue
            val sg = Json.str(a, "sg") ?: continue
            val salt = Json.str(a, "s") ?: continue
            if (text.length > MAX_ST || sg.length > MAX_SG) continue // longer than any real statement or signature
            val st = try {
                Json.parse(text)
            } catch (_: Exception) {
                continue
            }
            val t = Json.str(st, "t") ?: continue
            if (st.opt("v") != 2 || t !in types || Json.str(st, "u") != userId) continue
            var level = st.opt("l") as? Int ?: continue
            val match = (if (t == MAILDOMAIN) domainKey(Json.str(entry, "a")) else Verify.keyOf(t, entry)) ?: continue
            if (Verify.hash(t, salt, match) != Json.str(st, "h")) continue
            if (t == MAILDOMAIN) {
                if (!fresh(Json.str(st, "at"))) continue
                level = minOf(level, 1)
            }
            val bundle = try {
                key()
            } catch (_: Exception) {
                return best // the key could not be had or is not pinned: nothing is marked, and nothing remembered
            }
            if (signed(bundle, text, sg)) best = maxOf(best, level)
        }
        return best
    }

    /** A `maildomain` attestation holds while its `at` is less than 366 days ago. */
    private fun fresh(at: String?): Boolean {
        val time = at?.let {
            try {
                OffsetDateTime.parse(it).toInstant()
            } catch (_: Exception) {
                null
            }
        } ?: return false
        return Duration.between(time, clock()) < MAILDOMAIN_VALID
    }

    companion object {
        private const val CONTEXT = "monster-attestation"
        private const val MAX_VF = 5
        private const val MAX_ST = 1000
        private const val MAX_SG = 6000
        private const val CACHE = 2000
        const val MAILDOMAIN = "maildomain"
        private val MAILDOMAIN_VALID: Duration = Duration.ofDays(366)

        /**
         * The match key of type `maildomain`: the domain of a mail address that is one (exactly one "@", nothing else
         * around it; security review K4), or of "@domain", lower case; null for anything else (the app's Verify.domainKey).
         */
        fun domainKey(address: String?): String? = Verify.domainKey(address)

        /** The attestation key of mycontact.monster (production). */
        const val PRODUCTION_FP = "pV6+dYqHCycn1iQMg/Rpuh7qI99mH0+RZtk2x3jijro="

        /** The development server's key: accepted only for a server on this machine. */
        const val DEVELOPMENT_FP = "HGaJ4ZKDmdCCJr7dO6tE6cGF0jP6bjnmSTY+eFoUsOg="

        /**
         * The fingerprints accepted for [server]: $MONSTER_ATTESTATION_FP (comma-separated, for a key rotation) if set,
         * else production's, plus the development key for a server on this machine.
         */
        fun defaults(server: String): List<String> {
            System.getenv("MONSTER_ATTESTATION_FP")?.takeIf { it.isNotBlank() }?.let { env ->
                return env.split(',').map { it.trim() }.filter { it.isNotEmpty() }
            }
            val host = try {
                URI.create(server.trim()).host
            } catch (_: Exception) {
                null
            }
            val local = host == "localhost" || host == "127.0.0.1" || host == "[::1]" || host == "::1"
            return if (local) listOf(PRODUCTION_FP, DEVELOPMENT_FP) else listOf(PRODUCTION_FP)
        }
    }
}
