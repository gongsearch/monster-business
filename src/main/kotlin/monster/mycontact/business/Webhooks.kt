package monster.mycontact.business

import monster.mycontact.crypto.Kdf
import org.json.JSONObject
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant

/**
 * Checks a webhook call of mycontact.monster (business settings): POST {type, at} with the header X-Monster-Signature,
 * the hex HMAC-SHA256 of the body under the secret you set. The call carries no data: pull when it comes.
 */
object Webhooks {
    /** True if the body was signed with the secret and is at most [maxAge] old. */
    @JvmStatic
    @JvmOverloads
    fun verify(secret: String, body: ByteArray, signature: String?, maxAge: Duration = Duration.ofMinutes(10)): Boolean {
        if (signature == null) return false
        val expected = Kdf.hmacSha256(secret.toByteArray(Charsets.UTF_8), body).joinToString("") { "%02x".format(it) }
        if (!MessageDigest.isEqual(expected.toByteArray(), signature.trim().lowercase().toByteArray())) return false
        val at = try {
            Instant.parse(JSONObject(String(body, Charsets.UTF_8)).getString("at"))
        } catch (e: Exception) {
            return false
        }
        return Duration.between(at, Instant.now()).abs() <= maxAge
    }
}
