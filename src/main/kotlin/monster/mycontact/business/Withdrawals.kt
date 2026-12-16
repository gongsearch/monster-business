package monster.mycontact.business

import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap

/**
 * Values a customer withdrew (PROTOCOL.md §8.1): a pull returns full cards, so a value the customer took out of what the
 * company sees is simply missing from the next one. This compares a pull with the state the previous one left: per
 * customer a fingerprint of the card, holding only the entry ids, the name parts given, the addresses of individual
 * mail entries (al: 1), a short keyed hash of each value (a value replaced under the same id is withdrawn too) and which
 * dates had a year, never the whole card.
 *
 * The hashes are HMAC-SHA256 under a key derived from the account key ([stateKey]; security review 2026-12-15, M21):
 * whoever reads the state file or a backup of it cannot confirm a guessed birthday, phone number or IBAN from it. They
 * are kept as `vk`; a state of library 1.7.0 or older has plain SHA-256 prefixes in `v`, which are compared once more
 * and replaced by the next state.
 *
 * The business terms (clause 3.1) ask the company to delete a withdrawn value within the agreed time.
 */
object Withdrawals {
    /**
     * The entry lists of a card, in the order they are reported (sm im ba pa pk: social media, messengers, bank
     * accounts, payment handles, public keys; lg bk tx rl wl sz: languages, booking links, business identifiers,
     * relations, wishlist links, sizes; o w cp: organisations, web sites, contact persons), then the single objects rh
     * and aw (reachability, away notice) with the pseudo id of their own name.
     */
    private val LISTS = listOf("m", "p", "a", "e", "sm", "im", "ba", "pa", "pk", "lg", "bk", "tx", "rl", "wl", "sz", "o", "w", "cp")
    private val SINGLES = listOf("rh", "aw")
    private val KINDS = LISTS + SINGLES

    /** The parts of the name object, in the order they are reported (nn, ad: the nickname and form of address of the company's group). */
    private val NAME = listOf("g", "f", "m", "p", "s", "c", "lf", "nn", "ad", "pg", "pf", "pr", "ab")

    private val YEAR = Regex("^\\d{4}-")

    /** What is not the value of an entry: its id, type, label, marks and attestations (a changed type withdraws nothing). */
    private val NOT_VALUE = listOf("id", "t", "l", "pf", "al", "vf", "g", "gy")

    /**
     * A value's short hash, the first 16 hex digits: HMAC-SHA256 under [key] of its canonical JSON (an entry without
     * NOT_VALUE); without a key the plain SHA-256 of the earlier form.
     */
    private fun hash(value: Any?, key: ByteArray?): String {
        val v = if (value is JSONObject) JSONObject(value.toString()).also { o -> NOT_VALUE.forEach { o.remove(it) } } else value
        val text = canonical(v).toByteArray(Charsets.UTF_8)
        val d = if (key != null) monster.mycontact.crypto.Kdf.hmacSha256(key, text) else java.security.MessageDigest.getInstance("SHA-256").digest(text)
        return d.take(8).joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    /** The key of the state's hashes for an account: derived from the account key, purpose "withdrawn-state" (PROTOCOL.md §8.1). */
    @JvmStatic
    fun stateKey(accountKey: ByteArray): ByteArray = monster.mycontact.crypto.AccountKeys.derive(accountKey, "withdrawn-state")

    /** JSON with sorted keys at every level, as JavaScript's JSON.stringify writes it (the Python port's canonical). */
    private fun canonical(value: Any?): String = monster.mycontact.android.e2e.Json.canonical(value)

    /** Where the state of the last pull is kept, per company account (FileMarks: in the state directory). */
    interface Store {
        /** The state of [account]'s last pull ({customer id: fingerprint}), or null if there is none. */
        fun loadWithdrawals(account: String): JSONObject?

        fun saveWithdrawals(account: String, state: JSONObject)
    }

    /** Kept while the process runs: enough for a long-running service, not for a command run now and then. */
    class MemoryStore : Store {
        private val states = ConcurrentHashMap<String, String>()
        override fun loadWithdrawals(account: String): JSONObject? = states[account]?.let { JSONObject(it) }
        override fun saveWithdrawals(account: String, state: JSONObject) {
            states[account] = state.toString()
        }
    }

    /** One customer's fingerprint on its own: a card that breaks it (nested too deep, too large) must not stop the others (M7). */
    private fun safe(userId: String, work: () -> JSONObject): JSONObject? = try {
        monster.mycontact.android.e2e.Json.guarded(work)
    } catch (e: Exception) {
        monster.mycontact.android.e2e.Log.w("monster-business", "A customer's card cannot be compared: " + e.javaClass.simpleName)
        null
    }

    private fun nonEmpty(v: Any?): String? = (v as? String)?.takeIf { it.isNotEmpty() }

    private fun aliased(e: JSONObject): Boolean = (e.opt("al") as? Number)?.let { it is Int && it == 1 } == true

    private fun entries(contact: JSONObject, list: String): List<JSONObject> {
        val a = contact.opt(list) as? JSONArray ?: return emptyList()
        return (0 until a.length()).mapNotNull { a.opt(it) as? JSONObject }
    }

    /**
     * The fingerprint of a card (PROTOCOL.md §8.1): {m … cp: the ids (non-empty strings) of its entries, sorted; rh, aw:
     * ["rh"], ["aw"] when the card has one; n: the name parts with a non-empty string, in the order g f m p s c lf nn ad
     * pg pf pr ab; al: {id: address} of the mail entries with al: 1; vk: {kind: {id or name part: keyed hash of its
     * value}} (without [key]: v, the plain hashes of the earlier form); y: the ids of e entries whose date has a year}.
     * Empty parts are left out.
     */
    @JvmStatic
    @JvmOverloads
    fun fingerprint(contact: JSONObject, key: ByteArray? = null): JSONObject {
        val out = JSONObject()
        val v = JSONObject()
        for (list in LISTS) {
            val hashes = sortedMapOf<String, String>()
            for (e in entries(contact, list)) {
                val id = nonEmpty(e.opt("id")) ?: continue
                if (id !in hashes) hashes[id] = hash(e, key)
            }
            if (hashes.isNotEmpty()) {
                out.put(list, JSONArray(hashes.keys.toList()))
                v.put(list, JSONObject(hashes as Map<*, *>))
            }
        }
        for (single in SINGLES) {
            val o = contact.opt(single) as? JSONObject ?: continue
            if (o.isEmpty) continue
            out.put(single, JSONArray(listOf(single)))
            v.put(single, JSONObject().put(single, hash(o, key)))
        }
        val n = contact.opt("n") as? JSONObject
        val parts = if (n == null) emptyList() else NAME.filter { nonEmpty(n.opt(it)) != null }
        if (parts.isNotEmpty()) {
            out.put("n", JSONArray(parts))
            v.put("n", JSONObject().also { h -> for (part in parts) h.put(part, hash(n!!.opt(part), key)) })
        }
        if (!v.isEmpty) out.put(if (key != null) "vk" else "v", v)
        val years = entries(contact, "e").filter { nonEmpty(it.opt("id")) != null && (it.opt("d") as? String)?.let { d -> YEAR.containsMatchIn(d) } == true }
            .map { it.getString("id") }.toSortedSet()
        if (years.isNotEmpty()) out.put("y", JSONArray(years.toList()))
        val al = JSONObject()
        for (e in entries(contact, "m")) {
            val id = nonEmpty(e.opt("id")) ?: continue
            val a = nonEmpty(e.opt("a")) ?: continue
            if (aliased(e) && !al.has(id)) al.put(id, a)
        }
        if (!al.isEmpty) out.put("al", al)
        return out
    }

    private fun strings(o: JSONObject, key: String): List<String> {
        val a = o.opt(key) as? JSONArray ?: return emptyList()
        return (0 until a.length()).mapNotNull { a.opt(it) as? String }
    }

    private fun removedIds(current: JSONObject): Set<String> {
        val r = current.opt("removed") as? JSONArray ?: return emptySet()
        return (0 until r.length()).mapNotNull { (r.opt(it) as? JSONObject)?.let { x -> x.opt("userId") as? String } }.toSet()
    }

    /** Each customer of the result once (the first entry of a user id), with its card or null. */
    private fun customers(current: JSONObject): List<Pair<String, JSONObject?>> {
        val a = current.opt("customers") as? JSONArray ?: return emptyList()
        val seen = HashSet<String>()
        val out = ArrayList<Pair<String, JSONObject?>>()
        for (i in 0 until a.length()) {
            val c = a.opt(i) as? JSONObject ?: continue
            val id = c.opt("userId") as? String ?: continue
            if (seen.add(id)) out.add(id to (c.opt("contact") as? JSONObject))
        }
        return out
    }

    /**
     * The values withdrawn between the state of the previous pull ([previous], null if there was none) and the result
     * of this one ([current], the JSON of [Pull.toJson]: at, customers, removed). Only customers with a card in both
     * count; one without a card now (unavailable) or a removed one reports nothing. Order: customers as in [current];
     * per customer m … cp, rh, aw (ids sorted) and then n (g f m p s c lf nn ad pg pf pr ab). Reasons: removed;
     * replaced (a new individual address, with the old one; or a value changed under the same id, when the previous
     * state has its hash); reduced (a date whose year is now hidden).
     *
     * [key]: the key of the state's hashes ([stateKey]); a previous fingerprint without keyed hashes (vk) is compared by
     * its plain ones (v). A customer whose card cannot be fingerprinted reports nothing (M7).
     */
    @JvmStatic
    @JvmOverloads
    fun withdrawn(previous: JSONObject?, current: JSONObject, key: ByteArray? = null): List<Withdrawn> {
        if (previous == null) return emptyList()
        val at = current.opt("at") as? String
        val removed = removedIds(current)
        val out = ArrayList<Withdrawn>()
        for ((userId, contact) in customers(current)) {
            if (userId in removed || contact == null) continue
            val before = previous.opt(userId) as? JSONObject ?: continue
            // keyed hashes when the previous state has them (or no key is used); else its plain ones, once more
            val keyed = key != null && before.opt("vk") is JSONObject
            val now = safe(userId) { fingerprint(contact, if (keyed) key else null) } ?: continue
            val oldAddresses = before.opt("al") as? JSONObject ?: JSONObject()
            val oldHashes = before.opt(if (keyed) "vk" else "v") as? JSONObject ?: JSONObject()
            val newHashes = now.optJSONObject(if (keyed) "vk" else "v") ?: JSONObject()
            val oldYears = strings(before, "y").toSet()
            val newYears = strings(now, "y").toSet()
            /** A value changed under the same id (only when the previous state has its hash: older states have none). */
            fun changed(kind: String, id: String): Boolean {
                val old = (oldHashes.opt(kind) as? JSONObject)?.opt(id) as? String ?: return false
                return newHashes.optJSONObject(kind)?.opt(id) != old
            }
            for (list in KINDS) {
                val present = strings(now, list).toSet()
                for (id in strings(before, list).sorted()) {
                    if (id !in present) {
                        out.add(Withdrawn(userId, list, id, "removed", null, at))
                        continue
                    }
                    val old = if (list == "m") oldAddresses.opt(id) as? String else null
                    if (old != null) {
                        val entry = entries(contact, "m").firstOrNull { it.opt("id") == id }
                        if (entry?.opt("a") != old) {
                            out.add(Withdrawn(userId, "m", id, "replaced", old, at))
                            continue
                        }
                    }
                    if (changed(list, id)) {
                        val reduced = list == "e" && id in oldYears && id !in newYears
                        out.add(Withdrawn(userId, list, id, if (reduced) "reduced" else "replaced", null, at))
                    }
                }
            }
            val parts = strings(now, "n").toSet()
            for (part in NAME) {
                if (part !in strings(before, "n")) continue
                if (part !in parts) out.add(Withdrawn(userId, "n", part, "removed", null, at))
                else if (changed("n", part)) out.add(Withdrawn(userId, "n", part, "replaced", null, at))
            }
        }
        return out
    }

    /**
     * The state after [current]: a fingerprint for each customer of the result; a customer without a card keeps the
     * one of [previous]; removed customers and those no longer in the result are dropped.
     */
    @JvmStatic
    @JvmOverloads
    fun next(previous: JSONObject?, current: JSONObject, key: ByteArray? = null): JSONObject {
        val removed = removedIds(current)
        val out = JSONObject()
        for ((userId, contact) in customers(current)) {
            if (userId in removed) continue
            // a card that cannot be fingerprinted keeps the previous one, like an unavailable card
            val fp = (if (contact != null) safe(userId) { fingerprint(contact, key) } else null) ?: previous?.opt(userId) as? JSONObject
            if (fp != null) out.put(userId, fp)
        }
        return out
    }
}
