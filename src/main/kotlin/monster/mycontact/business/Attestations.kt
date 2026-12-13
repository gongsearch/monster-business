package monster.mycontact.business

import monster.mycontact.android.e2e.B64
import monster.mycontact.android.e2e.Json
import monster.mycontact.android.e2e.Verify
import monster.mycontact.crypto.Identity
import org.json.JSONObject
import java.net.URI

/**
 * Checks the attestations on a customer's entries (PROTOCOL.md §6), stricter than the app's Verify.marks:
 * - the attestation key must be one of the pinned fingerprints, not just match the fingerprint the same answer gives;
 * - only version-2 statements count, and only for the account they name (`u`): a value copied with its mark from
 *   someone else's card proves nothing.
 *
 * @param accepted the accepted key fingerprints (base64 of SHA-256 of the bundle)
 */
internal class Attestations(private val fetch: (String) -> ByteArray, private val accepted: List<String>) {
    @Volatile private var key: Identity.PublicBundle? = null
    private val checked = java.util.concurrent.ConcurrentHashMap<String, Boolean>()

    /** The attestation key of GET /api/verify/key, accepted only if its fingerprint is pinned; cached. */
    fun key(): Identity.PublicBundle {
        key?.let { return it }
        val r = JSONObject(String(fetch("/api/verify/key"), Charsets.UTF_8))
        val bundle = Identity.PublicBundle(B64.dec(r.getString("bundle")))
        if (B64.enc(bundle.fingerprint()) !in accepted) throw SecurityException("the attestation key is not one of the pinned keys")
        key = bundle
        return bundle
    }

    /** The highest level of the entry's valid attestations of [type] for the account [userId] (0 if none). */
    fun level(type: String, entry: JSONObject?, userId: String): Int {
        if (entry == null || type == "phone") return 0
        val match = Verify.keyOf(type, entry) ?: return 0
        var best = 0
        for (a in Json.objects(entry.optJSONArray("vf")).take(MAX_VF)) {
            val text = Json.str(a, "st") ?: continue
            val sg = Json.str(a, "sg") ?: continue
            val salt = Json.str(a, "s") ?: continue
            val st = try {
                JSONObject(text)
            } catch (_: Exception) {
                continue
            }
            if (st.opt("v") != 2 || Json.str(st, "t") != type || Json.str(st, "u") != userId) continue
            val level = st.opt("l") as? Int ?: continue
            if (Verify.hash(type, salt, match) != Json.str(st, "h")) continue
            val bundle = try {
                key()
            } catch (_: Exception) {
                return best // the key could not be had or is not pinned: nothing is marked, and nothing remembered
            }
            val ok = checked.getOrPut("$text\n$sg") {
                try {
                    bundle.verify(CONTEXT, ByteArray(32), text.toByteArray(Charsets.UTF_8), B64.dec(sg))
                } catch (_: Exception) {
                    false
                }
            }
            if (ok) best = maxOf(best, level)
        }
        return best
    }

    companion object {
        private const val CONTEXT = "monster-attestation"
        private const val MAX_VF = 5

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
