package monster.mycontact.android.e2e

import monster.mycontact.crypto.Identity
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * The security check of keys and certificates (API docs/pgp-keys-draft.md §8), a port of the web's keypolicy.js and
 * policyload.js: rules the server publishes as data (GET /api/crypto-policy, signed by the attestation key, context
 * monster-crypto-policy) or the copy built in (resource crypto-policy.json); the newer version wins. A rule holds
 * conditions only; one with a field this client does not know never matches. Plain JVM (shared with monster-business
 * and the proxy).
 */
object CryptoPolicy {
    const val CONTEXT = "monster-crypto-policy"
    const val RESOURCE = "/crypto-policy.json"
    val LEVELS = listOf("note", "weak", "insecure") // worst last
    private val META = setOf("kind", "level", "reason", "source")
    private val CONDITIONS = setOf("alg", "bitsBelow", "curves", "hash", "keyVersion", "validityDaysOver", "expiresWithinDays", "noPostQuantum")
    private const val DAY = 86400L

    /** The facts a rule looks at: kind, key version, signature hash, validity in days, expiry (seconds), post-quantum, the key parts. */
    class Facts(val kind: String, val keyVersion: Int?, val hash: String?, val validityDays: Long?, val expires: Long?, val postQuantum: Boolean,
                val keys: List<PublicKeys.KeyPart>)

    /** The facts of an OpenPGP key (the web's keyFacts). */
    fun keyFacts(k: PublicKeys.PgpFacts): Facts = Facts("openpgp", k.version, k.hash,
        k.expires?.let { Math.floorDiv(it - k.created, DAY) }, k.expires, k.parts.any { it.pq }, k.parts)

    /** The facts of a certificate (the web's certFacts). */
    fun certFacts(c: PublicKeys.CertFacts): Facts = Facts("smime", null, c.hash, c.validityDays, c.notAfter, c.key.pq, listOf(c.key))

    /** One matching reason: its level, text key and source. */
    class Reason(val level: String, val reason: String, val source: String?)

    /** The verdict: the worst matching level (null: none) and every matching reason once, worst first. */
    class Verdict(val level: String?, val reasons: List<Reason>)

    /** A value or a list of values (the web's list()); JSON null is null, as in JavaScript and Python (A10). */
    private fun list(x: Any?): List<Any?> = (if (x is JSONArray) (0 until x.length()).map { x.opt(it) } else listOf(x)).map { if (it == JSONObject.NULL) null else it }

    private fun num(x: Any?): Double? = (x as? Number)?.toDouble()

    private fun same(a: Any?, b: Any?): Boolean = if (a is Number && b is Number) a.toDouble() == b.toDouble() else a == b

    private fun matches(rule: JSONObject, f: Facts, now: Long): Boolean {
        if (rule.opt("kind") != f.kind || rule.opt("level") !in LEVELS || rule.opt("reason") !is String) return false
        for (k in rule.keys()) if (k !in META && k !in CONDITIONS) return false
        // conditions on one key part (primary key or a subkey): one part must meet all of them
        if (rule.has("alg") || rule.has("bitsBelow") || rule.has("curves")) {
            val below = if (rule.has("bitsBelow")) num(rule.opt("bitsBelow")) else null
            val ok = f.keys.any { k ->
                (!rule.has("alg") || list(rule.opt("alg")).contains(k.alg)) &&
                    (!rule.has("bitsBelow") || (k.bits != null && below != null && k.bits < below)) &&
                    (!rule.has("curves") || list(rule.opt("curves")).contains(k.curve))
            }
            if (!ok) return false
        }
        if (rule.has("hash") && !list(rule.opt("hash")).contains(f.hash)) return false
        if (rule.has("keyVersion") && list(rule.opt("keyVersion")).none { same(it, f.keyVersion) }) return false
        if (rule.has("validityDaysOver")) {
            val n = num(rule.opt("validityDaysOver"))
            if (!(f.validityDays != null && n != null && f.validityDays > n)) return false
        }
        if (rule.has("expiresWithinDays")) {
            val n = num(rule.opt("expiresWithinDays"))
            if (!(f.expires != null && n != null && f.expires >= now && f.expires - now <= n * DAY)) return false
        }
        if (rule.has("noPostQuantum") && !f.postQuantum != (rule.opt("noPostQuantum") == true)) return false
        return true
    }

    /** The verdict of the rules on the facts at now (seconds since 1970). */
    fun evaluate(policy: JSONObject?, f: Facts, now: Long = System.currentTimeMillis() / 1000): Verdict {
        val reasons = ArrayList<Reason>()
        for (rule in Json.objects(policy?.optJSONArray("rules"))) {
            if (!matches(rule, f, now)) continue
            val level = rule.getString("level")
            val reason = rule.getString("reason")
            val source = Json.str(rule, "source")
            val known = reasons.indexOfFirst { it.reason == reason }
            if (known >= 0) {
                if (LEVELS.indexOf(level) > LEVELS.indexOf(reasons[known].level)) reasons[known] = Reason(level, reason, source)
                continue
            }
            reasons.add(Reason(level, reason, source))
        }
        val sorted = reasons.sortedByDescending { LEVELS.indexOf(it.level) } // stable: rule order within a level
        return Verdict(sorted.firstOrNull()?.level, sorted)
    }

    /** The level of a revoked key: worse than insecure (shown first, never from the rules). */
    const val REVOKED = "revoked"

    /** The verdict of an OpenPGP key: the rules' verdict, or REVOKED (worse than insecure) first when it is revoked (K8). */
    fun keyVerdict(policy: JSONObject?, k: PublicKeys.PgpFacts, now: Long = System.currentTimeMillis() / 1000): Verdict {
        val v = evaluate(policy, keyFacts(k), now)
        if (!k.revoked) return v
        return Verdict(REVOKED, listOf(Reason(REVOKED, REVOKED, null)) + v.reasons)
    }

    /** The verdict on a profile entry with its key, or null (fingerprint only, not readable, or a stored fp that is not the key's). */
    fun check(e: JSONObject, policy: JSONObject? = current(), now: Long = System.currentTimeMillis() / 1000): Verdict? {
        if (Json.blank(e.opt("ky")) || PublicKeys.entryError(e) != null) return null
        return if (e.opt("t") == PublicKeys.SMIME) PublicKeys.cert(Json.str(e, "ky"))?.let { evaluate(policy, certFacts(it), now) }
        else PublicKeys.pgp(Json.str(e, "ky"))?.let { keyVerdict(policy, it, now) }
    }

    /** A policy version: the date, a dot, the number of the day (security review K21). */
    val VERSION = Regex("^\\d{4}-\\d{2}-\\d{2}\\.[1-9]\\d{0,3}$")

    /**
     * -1, 0, 1: "2026-12-14.1" style versions (date, then the number of the day). A version not of that form is older
     * than every well-formed one (K21: a signed "9" must not win for good).
     */
    fun compareVersions(a: String?, b: String?): Int {
        val okA = VERSION.matches(a ?: "")
        val okB = VERSION.matches(b ?: "")
        if (!okA || !okB) return if (okA == okB) 0 else if (okA) 1 else -1
        val (da, na) = a!!.split('.')
        val (db, nb) = b!!.split('.')
        if (da != db) return if (da < db) -1 else 1
        return Integer.signum(na.toInt() - nb.toInt())
    }

    private fun wellFormed(p: JSONObject?): Boolean = p != null && p.opt("v") == 1 && (p.opt("version") as? String)?.let { VERSION.matches(it) } == true && p.opt("rules") is JSONArray &&
        (!p.has("texts") || p.opt("texts") is JSONObject || p.opt("texts") == JSONObject.NULL)

    /** The policy without sig and fp if the attestation key signed it (canonical JSON of the rest); else null. */
    fun verifyPolicy(signed: JSONObject?, bundle: Identity.PublicBundle): JSONObject? {
        if (signed == null || !wellFormed(signed)) return null
        val sig = Json.str(signed, "sig") ?: return null
        val rest = Json.copy(signed)
        rest.remove("sig")
        rest.remove("fp")
        return try {
            if (bundle.verify(CONTEXT, ByteArray(32), Json.canonical(rest).toByteArray(Charsets.UTF_8), B64.dec(sig))) rest else null
        } catch (_: Exception) {
            null
        }
    }

    /** The newer of two policies (null-safe). */
    fun newer(a: JSONObject?, b: JSONObject?): JSONObject? {
        if (a == null || !wellFormed(a)) return if (b != null && wellFormed(b)) b else null
        if (b == null || !wellFormed(b)) return a
        return if (compareVersions(b.optString("version"), a.optString("version")) > 0) b else a
    }

    /** The rule file's own text of a reason in a language, else English, else the key. */
    fun reasonText(p: JSONObject?, reason: String, lang: String?): String {
        val t = p?.optJSONObject("texts")?.optJSONObject(reason)
        fun s(k: String) = Json.str(t, k)?.ifEmpty { null }
        return s(lang ?: "") ?: s((lang ?: "").take(2)) ?: s("en") ?: reason
    }

    // ------------------------------------------------------------------ loading

    @Volatile private var builtIn: JSONObject? = null
    @Volatile private var current: JSONObject? = null
    @Volatile private var checkedAt = 0L
    private const val MAX_AGE_MS = 3600_000L

    /** The copy built into this client (the API's src/main/resources/crypto-policy.json). */
    fun builtIn(): JSONObject = builtIn ?: JSONObject(
        (CryptoPolicy::class.java.getResourceAsStream(RESOURCE) ?: throw IllegalStateException("crypto-policy.json missing"))
            .use { String(it.readBytes(), Charsets.UTF_8) },
    ).also { builtIn = it }

    /** The policy in force: the built-in copy, or the server's (checked) when newer. */
    fun current(): JSONObject = current ?: builtIn()

    /** For tests: back to the built-in copy. */
    fun reset() {
        current = null
        checkedAt = 0
    }

    /** The higher of two versions (null-safe). */
    private fun higher(a: String?, b: String?): String? = if (a == null) b else if (b == null) a else if (compareVersions(b, a) > 0) b else a

    /**
     * Loads (at most hourly) and checks the server's rule file; a cached file is checked again before it is used.
     * [key]: the pinned attestation key (Verify.attestationKey); [cache]: where the file is kept between runs. Never
     * throws (offline: what is there stays). Blocking.
     *
     * Never backwards (security review 2026-12-14 A5, API review K13): the policy in force is the newest of the built-in
     * copy, the one in memory, the cached one and the fetched one; the highest version ever seen is kept in the cache
     * file, and a fetched file older than it is refused (an old, genuinely signed file is public). A failed fetch keeps
     * the cached, checked policy.
     */
    fun load(fetch: (String) -> ByteArray, key: () -> Identity.PublicBundle, cache: File? = null, now: Long = System.currentTimeMillis()): JSONObject {
        try {
            if (checkedAt != 0L && now - checkedAt < MAX_AGE_MS) return current()
            val bundle = key()
            var cached: JSONObject? = null
            var cachedFile: JSONObject? = null
            var cachedAt = 0L
            var highest: String? = null
            if (cache != null && cache.isFile) runCatching {
                val c = JSONObject(cache.readText())
                cachedAt = c.optLong("at")
                highest = Json.str(c, "highest")
                cachedFile = c.optJSONObject("file")
                cached = verifyPolicy(cachedFile, bundle)
            }
            var best = newer(newer(builtIn(), current), cached) ?: builtIn()
            if (cached == null || cachedAt <= now - MAX_AGE_MS) {
                val floor = higher(best.optString("version"), highest)
                val fresh = try {
                    val r = JSONObject(String(fetch("/api/crypto-policy"), Charsets.UTF_8))
                    verifyPolicy(r, bundle)?.let { it to r }
                } catch (_: Exception) {
                    null // offline: the cached, checked policy stays
                }
                if (fresh != null && compareVersions(fresh.first.optString("version"), floor) >= 0) {
                    best = newer(best, fresh.first) ?: best
                    if (cache != null) runCatching {
                        val tmp = File(cache.path + ".tmp")
                        tmp.writeText(JSONObject().put("at", now).put("file", fresh.second).put("highest", higher(floor, fresh.first.optString("version"))).toString())
                        if (!tmp.renameTo(cache)) tmp.delete()
                    }
                }
            }
            current = best
            checkedAt = now
        } catch (_: Exception) {
        }
        return current()
    }
}
