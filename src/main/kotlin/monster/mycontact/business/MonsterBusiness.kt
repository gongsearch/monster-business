package monster.mycontact.business

import monster.mycontact.android.e2e.AccountFlows
import monster.mycontact.android.e2e.B64
import monster.mycontact.android.e2e.Ctx
import monster.mycontact.android.e2e.Json
import monster.mycontact.android.e2e.ListMarks
import monster.mycontact.android.e2e.Lists
import monster.mycontact.android.e2e.Pins
import monster.mycontact.android.e2e.Sharing
import monster.mycontact.android.e2e.Transport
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
 *     for (Withdrawn w : pull.getWithdrawn()) { ... delete that value of w.getUserId() (w.getKind(), w.getId()) ... }
 * }
 * ```
 *
 * Each pull counts for metering when a customer's data changed since you last received them. Not thread-safe: one
 * instance per thread, or synchronize.
 */
class MonsterBusiness internal constructor(private val t: Transport, private val attestations: Attestations, private val c: Ctx) : AutoCloseable {

    /** The company account's id. */
    val userId: String get() = c.userId

    /**
     * Where the state of the last pull is kept, to report withdrawn values (PROTOCOL.md §8.1). Default: the rollback
     * mark's store if it keeps that too, else FileMarks in the default state directory ($MONSTER_STATE_DIR, else
     * $XDG_STATE_HOME/monster-business, else ~/.local/state/monster-business), so nothing withdrawn is missed after a
     * restart. Set Withdrawals.MemoryStore() only on purpose: then the first pull after a restart reports nothing.
     */
    var withdrawalState: Withdrawals.Store = (ListMarks.store as? Withdrawals.Store) ?: FileMarks(FileMarks.defaultDirectory())

    /**
     * All customers now (with their current data), the customers who stopped sharing since the last confirmed pull,
     * and the values customers withdrew since the previous pull (PROTOCOL.md §8.1).
     *
     * With [confirm] (the default) the removal notices are confirmed into the customers' logs at the end, after the
     * customers were read, and the state for withdrawn values is saved: an error before that leaves them for the next
     * pull. A notice that cannot be confirmed now (e.g. the customer's key changed) is still returned, and comes again
     * with the next pull. To be sure no removal or withdrawn value is lost even if your program stops right after this
     * call, pull with confirm = false, store the result, then call [confirmRemovals] with the pull.
     */
    @JvmOverloads
    fun pull(confirm: Boolean = true): Pull {
        val previous = withdrawalState.loadWithdrawals(c.userId)
        val list = Lists.load(c)
        val removed = notices(list)
        val customers = customers(list)
        val at = Instant.now().truncatedTo(ChronoUnit.MILLIS).toString()
        val plain = Pull(at, customers, removed).toJson()
        val key = Withdrawals.stateKey(c.keys.accountKey)
        val result = Pull(at, customers, removed, Withdrawals.withdrawn(previous, plain, key))
        result.state = Withdrawals.next(previous, plain, key)
        if (confirm) {
            try {
                saveState(result)
            } catch (e: Exception) {
                // not saved: the withdrawn values come again with the next pull
                monster.mycontact.android.e2e.Log.w(TAG, "The state of withdrawn values could not be saved", e)
            }
            if (removed.isNotEmpty()) {
                try {
                    confirmRemovals(removed)
                } catch (e: Exception) {
                    // not confirmed: the notices stay in the list and come again with the next pull
                    monster.mycontact.android.e2e.Log.w(TAG, "Removal notices could not be confirmed", e)
                }
            }
        }
        return result
    }

    /**
     * Confirms an earlier [pull] made with confirm = false, once its result is handed over: saves its state for
     * withdrawn values (the next pull reports only what was withdrawn after it), then confirms its removals as
     * [confirmRemovals] does. Returns the removals confirmed. If the state cannot be saved, this throws after the
     * removals were tried; its withdrawn values then come again with the next pull.
     */
    fun confirmRemovals(pull: Pull): List<Removal> {
        val saved = runCatching { saveState(pull) }
        val done = confirmRemovals(pull.removed)
        saved.getOrThrow()
        return done
    }

    private fun saveState(pull: Pull) {
        pull.state?.let { withdrawalState.saveWithdrawals(c.userId, it) }
    }

    /**
     * Confirms removals of an earlier [pull] (made with confirm = false) into the customers' sharing logs (notice_seen)
     * and drops their notices. Returns those confirmed; the others come again with the next pull.
     */
    fun confirmRemovals(removed: List<Removal>): List<Removal> {
        val wanted = removed.mapNotNull { it.mailbox }.toSet()
        if (wanted.isEmpty()) return emptyList()
        val notices = Json.objects(Lists.load(c).optJSONArray("nts")).filter { it.opt("m")?.toString() in wanted }
        if (notices.isEmpty()) return emptyList()
        val name = Sharing.myName(c)
        val done = notices.filter { n ->
            try {
                Sharing.noteFor(c, Json.str(n, "o") ?: throw SecurityException("a notice without its customer"), "notice_seen", name)
                true
            } catch (e: Exception) {
                monster.mycontact.android.e2e.Log.w(TAG, "A removal notice could not be confirmed", e)
                false
            }
        }
        if (done.isEmpty()) return emptyList()
        val ids = done.map { it.opt("m")?.toString() }.toSet()
        Lists.update(c) { l ->
            l.put("nts", JSONArray(Json.objects(l.optJSONArray("nts")).filter { it.opt("m")?.toString() !in ids }))
        }
        return done.map { removal(it) }
    }

    /** The counters of this and earlier months ({months: [{month, update, customer}], plan}). */
    fun usage(): JSONObject = c.v2("business/usage")

    /** Ends the session on the server. */
    override fun close() {
        try {
            t.post("/api/account/logout", JSONObject())
        } catch (_: Exception) {
            // gone already
        }
    }

    /**
     * The level an entry has now: its attestations, checked here against the pinned attestation key, for this
     * customer's account only (PROTOCOL.md §6).
     */
    private fun verified(field: Field, entry: JSONObject?, customer: String): Int = try {
        attestations.level(field.type, entry, customer)
    } catch (_: Exception) {
        0
    }

    /** The removal notices of the list (list.nts, PROTOCOL.md §7), not confirmed yet. */
    private fun notices(list: JSONObject): List<Removal> =
        Json.objects(list.optJSONArray("nts")).filter { Json.str(it, "o") != null }.map { removal(it) }

    private fun removal(n: JSONObject) = Removal(n.getString("o"), Json.str(n, "ref"), Json.str(n, "c"), n.opt("m")?.toString())

    /** The customers of the list's in, each on its own: one that does not check out is unavailable (contact null). */
    private fun customers(list: JSONObject): List<Customer> = BusinessViews.read(c, list).map { r ->
        val dr = r.entry.optJSONObject("dr")
        val since = Json.str(r.entry, "c")
        val request = dr?.let { Json.str(it, "id") }
        val ref = dr?.let { Json.str(it, "ref") }
        val raw = try {
            Json.objects(dr?.optJSONArray("f")).map { Field(it.optString("t"), Json.str(it, "e"), it.optInt("l"), it.optString("s"), 0) }
        } catch (e: Exception) {
            monster.mycontact.android.e2e.Log.w(TAG, "A data request answer is not readable", e)
            emptyList()
        }
        try {
            Json.guarded {
                // a card that cannot be walked (the withdrawal step, toJson) is unavailable, on its own (M7)
                r.contact?.let { Withdrawals.fingerprint(it) }
                val partial = Customer(r.owner, since, request, ref, raw, r.contact)
                Customer(r.owner, since, request, ref, raw.map { f -> Field(f.type, f.entry, f.level, f.status, verified(f, partial.entry(f), r.owner)) }, r.contact)
            }
        } catch (e: Exception) {
            monster.mycontact.android.e2e.Log.w(TAG, "A customer's card is not readable", e)
            Customer(r.owner, since, request, ref, raw, null)
        }
    }

    companion object {
        const val VERSION = "1.8.0"
        const val SERVER = "https://mycontact.monster"
        private const val TAG = "monster-business"
        private val KEY = Regex("^mcm_([A-Za-z0-9_-]{8,24})\\.([A-Za-z0-9_-]{43})$")

        // the team account and its key, built in as in the app (production only)
        private const val TEAM_ACCOUNT = "7c5eae96-5fb7-4b85-b9b3-fccc42dd744f"
        private const val TEAM_FP = "Qy9ad7dFYLAR6viBjcIDKFt6rOqtLBX_keqHsMuDQl8"

        /**
         * Logs in with an API key (mcm_…) at [server] (default the production server). [attestationKeys]: the accepted
         * fingerprints of the attestation key (base64 of SHA-256 of its bundle); default $MONSTER_ATTESTATION_FP
         * (comma-separated) or the built-in production key (and the development key for a server on this machine).
         */
        @JvmStatic
        @JvmOverloads
        fun login(apiKey: String, server: String = SERVER, attestationKeys: List<String>? = null): MonsterBusiness {
            val m = KEY.matchEntire(apiKey.trim()) ?: throw IllegalArgumentException("This is not an API key of mycontact.monster.")
            if (server.trimEnd('/') == SERVER) {
                Pins.teamAccount = TEAM_ACCOUNT
                Pins.teamFp = TEAM_FP
            }
            val http = Http(server)
            return login(m.value, http, attestationKeys ?: Attestations.defaults(server)) { http.get(it) }
        }

        /**
         * The login over any transport (the test vectors run it against a stand-in server; PROTOCOL.md §3). [clock]: the
         * time attestation ages are counted against (the vectors' scenario fixes it).
         */
        internal fun login(apiKey: String, t: Transport, attestationKeys: List<String> = listOf(Attestations.PRODUCTION_FP),
                           clock: () -> Instant = Instant::now, get: (String) -> ByteArray): MonsterBusiness {
            val m = KEY.matchEntire(apiKey.trim()) ?: throw IllegalArgumentException("This is not an API key of mycontact.monster.")
            val (id, secretText) = m.destructured
            val secret = B64.fromUrl(secretText)
            val auth = Kdf.hmacSha256(secret, "monster-bkey:auth".toByteArray())
            val wrapKey = Kdf.hmacSha256(secret, "monster-bkey:wrap".toByteArray())
            val r = t.post("/api/b/v1/login", JSONObject().put("key", id + "." + B64.enc(auth)))
            val accountKey = Aead.open(wrapKey, B64.dec(r.getString("wrap")), "monster-bkey:$id".toByteArray())
            val keys = AccountFlows.openIdentity(r.getString("userid"), accountKey, r.getString("identity"), r.getString("publicKey"))
            return MonsterBusiness(t, Attestations(get, attestationKeys, clock), Ctx(t, keys, fetch = get))
        }
    }
}
