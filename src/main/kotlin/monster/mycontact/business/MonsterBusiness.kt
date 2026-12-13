package monster.mycontact.business

import monster.mycontact.android.e2e.AccountFlows
import monster.mycontact.android.e2e.B64
import monster.mycontact.android.e2e.Ctx
import monster.mycontact.android.e2e.Json
import monster.mycontact.android.e2e.Lists
import monster.mycontact.android.e2e.Pins
import monster.mycontact.android.e2e.Sharing
import monster.mycontact.android.e2e.Transport
import monster.mycontact.android.e2e.Verify
import monster.mycontact.crypto.Aead
import monster.mycontact.crypto.Kdf
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.time.temporal.ChronoUnit

/**
 * A company's own systems at mycontact.monster (PROTOCOL.md): log in with an API key from
 * the company portal, then [pull] the customers who answered your data requests. The key opens the account key here;
 * the customers' data are decrypted on this machine, never on the server.
 *
 * ```java
 * try (MonsterBusiness monster = MonsterBusiness.login(System.getenv("MONSTER_API_KEY"))) {
 *     Pull pull = monster.pull();
 *     for (Customer c : pull.getCustomers()) { ... c.getUserId(), c.getRef(), c.getContact() ... }
 *     for (Removal r : pull.getRemoved()) { ... delete r.getUserId()'s data unless the law requires keeping them ... }
 * }
 * ```
 *
 * Each pull counts for metering when a customer's data changed since you last received them. Not thread-safe: one
 * instance per thread, or synchronize.
 */
class MonsterBusiness internal constructor(private val t: Transport, private val get: (String) -> ByteArray, private val c: Ctx) : AutoCloseable {

    /** The company account's id. */
    val userId: String get() = c.userId

    /** All customers now (with their current data), and the customers who stopped sharing since the last pull. */
    fun pull(): Pull {
        val removed = confirmNotices()
        val list = Lists.load(c)
        val customers = Sharing.incomingViews(c, list).map { r ->
            val dr = r.entry.optJSONObject("dr")
            val raw = Json.objects(dr?.optJSONArray("f"))
            val partial = Customer(r.entry.optString("o"), Json.str(r.entry, "c"), dr?.let { Json.str(it, "id") }, dr?.let { Json.str(it, "ref") },
                raw.map { Field(it.optString("t"), Json.str(it, "e"), it.optInt("l"), it.optString("s"), 0) }, r.contact)
            val fields = partial.fields.map { f -> Field(f.type, f.entry, f.level, f.status, verified(f, partial.entry(f))) }
            Customer(partial.userId, partial.since, partial.request, partial.ref, fields, partial.contact)
        }
        return Pull(Instant.now().truncatedTo(ChronoUnit.MILLIS).toString(), customers, removed)
    }

    /** The counters of this and earlier months ({months: [{month, update, customer}], plan}). */
    fun usage(): JSONObject = c.v2("business/usage")

    /** Ends the session on the server. */
    override fun close() {
        try {
            t.post("/api/logout", JSONObject())
        } catch (_: Exception) {
            // gone already
        }
    }

    /** The level an entry has now: its attestations, checked here against the server's attestation key (§7.13). */
    private fun verified(field: Field, entry: JSONObject?): Int {
        if (entry == null || field.type == "phone") return 0 // no method for phones yet
        return try {
            Verify.marks(field.type, entry, get).maxOfOrNull { it.level } ?: 0
        } catch (_: Exception) {
            0
        }
    }

    /** Removal notices (list.nts), each confirmed into the customer's sharing log (notice_seen). */
    private fun confirmNotices(): List<Removal> {
        val notices = Json.objects(Lists.load(c).optJSONArray("nts"))
        if (notices.isEmpty()) return emptyList()
        val name = Sharing.myName(c)
        val done = notices.filter { n ->
            try {
                Sharing.noteFor(c, n.getString("o"), "notice_seen", name)
                true
            } catch (e: Exception) {
                monster.mycontact.android.e2e.Log.w(TAG, "A removal notice could not be confirmed", e)
                false
            }
        }
        val ids = done.map { it.opt("m")?.toString() }.toSet()
        Lists.update(c) { l ->
            l.put("nts", JSONArray(Json.objects(l.optJSONArray("nts")).filter { it.opt("m")?.toString() !in ids }))
        }
        return done.map { Removal(it.getString("o"), Json.str(it, "ref"), Json.str(it, "c")) }
    }

    companion object {
        const val VERSION = "1.0.0"
        const val SERVER = "https://mycontact.monster"
        private const val TAG = "monster-business"
        private val KEY = Regex("^mcm_([A-Za-z0-9_-]{8,24})\\.([A-Za-z0-9_-]{43})$")

        // the team account and its key, built in as in the app (production only)
        private const val TEAM_ACCOUNT = "7c5eae96-5fb7-4b85-b9b3-fccc42dd744f"
        private const val TEAM_FP = "Qy9ad7dFYLAR6viBjcIDKFt6rOqtLBX_keqHsMuDQl8"

        /** Logs in with an API key (mcm_…) at [server] (default the production server). */
        @JvmStatic
        @JvmOverloads
        fun login(apiKey: String, server: String = SERVER): MonsterBusiness {
            val m = KEY.matchEntire(apiKey.trim()) ?: throw IllegalArgumentException("This is not an API key of mycontact.monster.")
            if (server.trimEnd('/') == SERVER) {
                Pins.teamAccount = TEAM_ACCOUNT
                Pins.teamFp = TEAM_FP
            }
            val http = Http(server)
            return login(m.value, http) { http.get(it) }
        }

        /** The login over any transport (the test vectors run it against a stand-in server; PROTOCOL.md §3). */
        internal fun login(apiKey: String, t: Transport, get: (String) -> ByteArray): MonsterBusiness {
            val m = KEY.matchEntire(apiKey.trim()) ?: throw IllegalArgumentException("This is not an API key of mycontact.monster.")
            val (id, secretText) = m.destructured
            val secret = B64.fromUrl(secretText)
            val auth = Kdf.hmacSha256(secret, "monster-bkey:auth".toByteArray())
            val wrapKey = Kdf.hmacSha256(secret, "monster-bkey:wrap".toByteArray())
            val r = t.post("/api/b/v1/login", JSONObject().put("key", id + "." + B64.enc(auth)))
            val accountKey = Aead.open(wrapKey, B64.dec(r.getString("wrap")), "monster-bkey:$id".toByteArray())
            val keys = AccountFlows.openIdentity(r.getString("userid"), accountKey, r.getString("identity"), r.getString("publicKey"))
            return MonsterBusiness(t, get, Ctx(t, keys, fetch = get))
        }
    }
}
