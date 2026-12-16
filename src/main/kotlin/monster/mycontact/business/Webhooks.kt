package monster.mycontact.business

import monster.mycontact.crypto.Kdf
import org.json.JSONObject
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant

/**
 * Checks a webhook call of mycontact.monster (business settings): POST {type, at} with the header X-Monster-Signature,
 * the hex HMAC-SHA256 of the body under the secret you set. The call carries no data: pull when it comes.
 *
 * [verify] takes the same signed call again while it is recent (a replay only triggers one more pull). To take each
 * call once, keep a [Seen] and call its verify.
 */
object Webhooks {
    /** True if the body was signed with the secret and is at most [maxAge] old. */
    @JvmStatic
    @JvmOverloads
    fun verify(secret: String, body: ByteArray, signature: String?, maxAge: Duration = Duration.ofMinutes(10)): Boolean {
        // an empty secret signs nothing: anyone can compute that signature (security review 2026-12-15, M19)
        require(secret.isNotEmpty()) { "The webhook secret must not be empty" }
        if (signature == null) return false
        val expected = Kdf.hmacSha256(secret.toByteArray(Charsets.UTF_8), body).joinToString("") { "%02x".format(it) }
        if (!MessageDigest.isEqual(expected.toByteArray(), signature.trim().lowercase().toByteArray())) return false
        val at = try {
            Instant.parse(monster.mycontact.android.e2e.Json.parse(body).getString("at"))
        } catch (e: Exception) {
            return false
        }
        return Duration.between(at, Instant.now()).abs() <= maxAge
    }

    /**
     * Takes each signed call once: remembers the calls of the last [maxAge] (at most [max], while the process runs) and
     * refuses one seen before. Thread-safe.
     */
    class Seen @JvmOverloads constructor(private val maxAge: Duration = Duration.ofMinutes(10), private val max: Int = 10_000) {
        private val seen = LinkedHashMap<String, Instant>()

        /** As [Webhooks.verify], and false for a call verified here before. */
        fun verify(secret: String, body: ByteArray, signature: String?): Boolean {
            if (!Webhooks.verify(secret, body, signature, maxAge)) return false
            val id = MessageDigest.getInstance("SHA-256").digest(body).joinToString("") { "%02x".format(it) }
            val now = Instant.now()
            synchronized(seen) {
                // a verified call is at most maxAge from now, so entries twice that old can never match again
                seen.values.removeIf { Duration.between(it, now) > maxAge.multipliedBy(2) }
                if (seen.containsKey(id)) return false
                if (seen.size >= max) seen.remove(seen.keys.first())
                seen[id] = now
            }
            return true
        }
    }
}
