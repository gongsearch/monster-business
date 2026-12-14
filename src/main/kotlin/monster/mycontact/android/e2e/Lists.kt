package monster.mycontact.android.e2e

import monster.mycontact.android.api.ApiException
import monster.mycontact.crypto.AccountKeys
import monster.mycontact.crypto.Aead
import monster.mycontact.crypto.Box
import monster.mycontact.crypto.Identity
import monster.mycontact.crypto.Tokens
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * The connection list (docs/e2e-spec.md §7.2, §9), as the web's src/e2e/list.js: one blob only the account key opens,
 * plus an inbox of events other clients posted as boxes signed by their identity. The client merges the inbox into
 * the list and writes it back with compare-and-set; the merged events go in the same call. The list is the same JSON
 * the web writes (see list.js for its parts: out, in, req, sent, inv, fps, mig, ab, tg, ob, ol, abv, pb, pbr, pbx,
 * dlg, dlr, dla, rk, rtd, oxk; oid the earlier form of oxk, see retire/dropSeeds).
 */
object Lists {
    val PARTS = listOf("out", "in", "req", "sent", "inv")
    const val DEFAULT_BOOK = "Personal"
    private const val CHANGED = 5
    private const val TAG = "e2e.Lists"

    /** A user's public key as found: fp the base64url fingerprint; rotated: followed a statement; changed: refused. */
    class Bundle(val bundle: Identity.PublicBundle, val fp: String, val rotated: Boolean = false, val changed: Boolean = false, val conflict: Boolean = false)

    fun json(value: Any): ByteArray = value.toString().toByteArray(Charsets.UTF_8)

    fun parse(data: ByteArray): JSONObject = JSONObject(String(data, Charsets.UTF_8))

    private fun normalized(list: JSONObject): JSONObject {
        for (part in PARTS + listOf("pb", "pbr", "pbx", "dlg", "dlr", "dla", "oxk", "sbw")) if (list.opt(part) !is JSONArray) list.put(part, JSONArray())
        if (list.opt("fps") !is JSONObject) list.put("fps", JSONObject())
        return list
    }

    /** Fills in what is missing on every write (AddressBooks.normalize): the first address book, memberships of new connections. */
    fun normalizeBooks(list: JSONObject): JSONObject {
        if (list.opt("ab") !is JSONArray) {
            list.put("ab", JSONArray().put(JSONObject().put("id", UUID.randomUUID().toString()).put("n", DEFAULT_BOOK).put("auto", true)))
        }
        if (list.opt("tg") !is JSONObject) list.put("tg", JSONObject())
        if (list.opt("abv") !is Number) list.put("abv", 1)
        val auto = Json.objects(list.getJSONArray("ab")).filter { it.optBoolean("auto") }.map { it.getString("id") }
        for (entry in arr(list, "in")) if (entry.opt("b") !is JSONArray) entry.put("b", Json.array(auto))
        return list
    }

    private fun needsBooks(list: JSONObject) =
        list.opt("ab") !is JSONArray || list.opt("tg") !is JSONObject || list.opt("abv") !is Number || arr(list, "in").any { it.opt("b") !is JSONArray }

    /** The entries of a part (objects only). */
    fun arr(list: JSONObject, part: String): List<JSONObject> = Json.objects(list.optJSONArray(part))

    private fun s(v: Any?): String = if (v == null || v == JSONObject.NULL) "" else v.toString()

    /** The data request part of a `shared` event, cleaned (§7.14; as the web's list.js dataRequest). */
    fun dataRequest(v: Any?): JSONObject? {
        val dr = v as? JSONObject ?: return null
        val id = s(dr.opt("id"))
        if (!Regex("[A-Za-z0-9_-]{12,32}").matches(id)) return null
        val out = JSONObject().put("id", id)
        if (dr.has("ref") && !dr.isNull("ref")) out.put("ref", s(dr.opt("ref")).take(64))
        val f = JSONArray()
        for (x in Json.objects(dr.optJSONArray("f")).take(20)) {
            f.put(JSONObject().put("t", s(x.opt("t")).take(16)).put("e", if (x.isNull("e")) JSONObject.NULL else s(x.opt("e")).take(64))
                .put("l", x.optInt("l", 0)).put("s", s(x.opt("s")).take(16)))
        }
        return out.put("f", f)
    }

    fun find(list: JSONObject, part: String, field: String, value: Any?): JSONObject? =
        arr(list, part).firstOrNull { s(it.opt(field)) == s(value) }

    fun remove(list: JSONObject, part: String, field: String, value: Any?): Boolean {
        val a = list.optJSONArray(part) ?: return false
        for (i in 0 until a.length()) {
            val e = a.optJSONObject(i) ?: continue
            if (s(e.opt(field)) == s(value)) {
                a.remove(i)
                return true
            }
        }
        return false
    }

    /** Keeps the entries of a part that match. */
    fun retain(list: JSONObject, part: String, keep: (JSONObject) -> Boolean) {
        list.put(part, Json.array(arr(list, part).filter(keep)))
    }

    // ------------------------------------------------------------------ keys of others (§9)

    fun fingerprint(bundle: Identity.PublicBundle): String = B64.url(bundle.fingerprint())

    fun myFingerprint(c: Ctx): String = fingerprint(c.keys.identity.bundle())

    private val earlier = HashMap<String, Identity>()

    // My earlier identities (§7.11, a key change), as the web's oldkeys.js: oxk [{x, b}] holds each one's X-Wing private
    // key (Identity.decryptionKey()) and public bundle, base64: enough to open boxes made for it, not to sign. oid
    // [seed] is the earlier form (whole seeds): still read; every write turns it into oxk and drops the seeds, since
    // whoever opens the list (also a proxy key) must not get a key that signs (security review of the local proxy, P1).

    /** {x, b} of an identity (a full or a decrypt-only one). */
    fun retiredEntry(identity: Identity): JSONObject =
        JSONObject().put("x", B64.enc(identity.decryptionKey())).put("b", B64.enc(identity.bundle().encoded()))

    /** Adds an identity being retired (a key change) to oxk, unless it is there. */
    fun retire(list: JSONObject, identity: Identity): JSONObject {
        val entry = retiredEntry(identity)
        val oxk = list.optJSONArray("oxk") ?: JSONArray().also { list.put("oxk", it) }
        if (Json.objects(oxk).none { it.optString("b") == entry.getString("b") }) oxk.put(entry)
        return list
    }

    /** Turns seeds of the earlier form (oid) into oxk entries and drops them; true if the list changed. */
    fun dropSeeds(list: JSONObject): Boolean {
        if (!list.has("oid")) return false
        for (seed in Json.strings(list.optJSONArray("oid"))) retire(list, Identity.fromSeed(B64.dec(seed)))
        list.remove("oid")
        return true
    }

    /** True if the list still holds seeds of the earlier form. */
    fun hasSeeds(list: JSONObject?): Boolean = (list?.optJSONArray("oid")?.length() ?: 0) > 0

    /** The list's earlier identities: decrypt-only ones from oxk, full ones from seeds of the earlier form (oid). */
    fun earlierIdentities(list: JSONObject?): List<Identity> {
        val out = mutableListOf<Identity>()
        for (e in Json.objects(list?.optJSONArray("oxk"))) {
            val x = e.opt("x") as? String ?: continue
            val b = e.opt("b") as? String ?: continue
            val id = try {
                synchronized(earlier) { earlier.getOrPut("x:$x:$b") { Identity.decryptOnly(B64.dec(x), Identity.PublicBundle(B64.dec(b))) } }
            } catch (ex: Exception) {
                null // a damaged entry opens nothing
            }
            if (id != null) out.add(id)
        }
        for (seed in Json.strings(list?.optJSONArray("oid"))) out.add(synchronized(earlier) { earlier.getOrPut("s:$seed") { Identity.fromSeed(B64.dec(seed)) } })
        return out
    }

    /** My identities: the current one first, then the earlier ones of the list. */
    fun myIdentities(list: JSONObject?, base: Identity): List<Identity> = listOf(base) + earlierIdentities(list)

    class OpenedBox(val opened: Box.Opened, val fp: ByteArray, val identity: Identity)

    /** Opens a box made for one of my identities. */
    fun openBox(c: Ctx, list: JSONObject?, context: String, data: ByteArray, base: Identity = c.keys.identity): OpenedBox {
        var failure: Exception? = null
        for (identity in myIdentities(list, base)) {
            try {
                return OpenedBox(Box.open(identity, context, data), identity.bundle().fingerprint(), identity)
            } catch (e: Exception) {
                failure = e
            }
        }
        throw failure ?: IllegalStateException("no identity")
    }

    /** True if the pinned key handed over to the current one through rotation statements (§9). */
    private fun rotatedFrom(pinned: String, statements: JSONArray?, current: Identity.PublicBundle): Boolean {
        val list = Json.strings(statements)
        if (list.isEmpty()) return false
        return try {
            val parts = list.map { B64.dec(it) }
            val olds = parts.map { Identity.PublicBundle(it.copyOfRange(0, Identity.BUNDLE)) }
            var start = -1
            for (i in olds.indices) if (fingerprint(olds[i]) == pinned) start = i
            if (start < 0) return false
            for (i in start until olds.size) {
                val next = if (i + 1 < olds.size) olds[i + 1] else current
                if (!olds[i].verifyRotation(next, parts[i].copyOfRange(Identity.BUNDLE, parts[i].size))) return false
            }
            true
        } catch (e: Exception) {
            false
        }
    }

    /**
     * The public bundles of users. Accounts of the old kind are left out. Checks the pins of the list; a changed key
     * is marked (nothing is encrypted to it until the user confirms). Pins unknown users into the list (the caller
     * writes it).
     */
    fun bundles(c: Ctx, list: JSONObject?, ids: Collection<String?>): Map<String, Bundle> {
        val wanted = ids.filterNotNull().filter { it.isNotEmpty() }.distinct()
        if (wanted.isEmpty()) return emptyMap()
        val r = c.v2("keys", JSONObject().put("ids", Json.array(wanted)))
        val keys = r.optJSONObject("keys")
        val rot = r.optJSONObject("rot")
        val fps = list?.optJSONObject("fps")
        val out = HashMap<String, Bundle>()
        for (id in wanted) {
            val encoded = Json.str(keys, id) ?: continue
            val bundle = Identity.PublicBundle(B64.dec(encoded))
            val fp = fingerprint(bundle)
            // the team account's key comes with the build (TEAM_FP): compared like a pinned key, never first-used
            val team = id == Pins.teamAccount && Pins.teamFp.isNotEmpty()
            if (team && list != null && Json.str(fps, id) == null) fps?.put(id, Pins.teamFp)
            if (team && list == null && fp != Pins.teamFp && !rotatedFrom(Pins.teamFp, rot?.optJSONArray(id), bundle)) {
                out[id] = Bundle(bundle, fp, changed = true)
                continue
            }
            val pinned = Json.str(fps, id)
            if (list != null && pinned != null && pinned != fp) {
                if (rotatedFrom(pinned, rot?.optJSONArray(id), bundle)) {
                    fps!!.put(id, fp)
                    if (list.opt("rtd") !is JSONObject) list.put("rtd", JSONObject())
                    list.getJSONObject("rtd").put(id, 1)
                    out[id] = Bundle(bundle, fp, rotated = true)
                } else {
                    // a second successor of a key I already followed away from: someone else holds that old key too (a
                    // removed delegate, with the server's help); one of the two successors is not the person's
                    val earlier = Json.strings(list.optJSONObject("rh")?.optJSONArray(id))
                    val conflict = earlier.any { rotatedFrom(it, rot?.optJSONArray(id), bundle) }
                    out[id] = Bundle(bundle, fp, changed = true, conflict = conflict)
                }
            } else {
                fps?.put(id, fp)
                out[id] = Bundle(bundle, fp)
            }
        }
        return out
    }

    /** A link's "token.fingerprint", both base64url (security review 2026-12-09: the fingerprint is required), or null. */
    fun splitLink(text: Any?, tokenLength: Int): Pair<String, String>? {
        val parts = (text as? String ?: return null).trim().split('.')
        if (parts.size != 2 || !Regex("^[A-Za-z0-9_-]{$tokenLength}$").matches(parts[0]) || !Regex("^[A-Za-z0-9_-]{43}$").matches(parts[1])) return null
        return parts[0] to parts[1]
    }

    /** The inviter's key must be the one the link names; a changed key is refused too. Pins it into list (unwritten). */
    fun checkLinkKey(c: Ctx, list: JSONObject?, id: String, fp: String) {
        val b = bundles(c, list, listOf(id))[id] ?: throw refuse(409, "not_upgraded")
        if (b.fp != fp) throw refuse(409, "key_mismatch")
        if (b.changed) throw refuse(409, "key_changed")
    }

    /** One user's bundle to encrypt to; refuses accounts of the old kind and changed keys. */
    fun bundleOf(c: Ctx, list: JSONObject?, id: String): Identity.PublicBundle {
        val b = bundles(c, list, listOf(id))[id] ?: throw refuse(409, "not_upgraded")
        if (b.changed) throw refuse(409, "key_changed")
        return b.bundle
    }

    // ------------------------------------------------------------------ inbox events

    /** Posts an event to a user's inbox: a box signed by me; f names me. */
    fun post(c: Ctx, list: JSONObject?, user: String, event: JSONObject) {
        val to = bundleOf(c, list, user)
        // i and t, signed with the rest: the recipient takes each event once and not when it is old (security review #30)
        val e = Json.copy(event).put("f", c.userId).put("i", B64.url(ByteArray(12).also { RANDOM.nextBytes(it) }))
            .put("t", System.currentTimeMillis())
        val data = Box.sealSigned(c.keys.identity, to, "inbox:$user", json(e))
        try {
            c.v2("inbox/post", JSONObject().put("user", user).put("data", B64.enc(data)))
        } catch (x: ApiException) {
            if (x.status == 409) throw refuse(409, "not_upgraded")
            throw x
        }
        synchronized(sentEvents) { sentEvents.add(Sent(c.userId, user, e)) }
        // into the outbox now, unless the list is being written anyway (then that write takes it)
        if ((writing.get() ?: 0) == 0) runCatching { update(c, null) }.onFailure { Log.w(TAG, "The outbox is written later", it) }
    }

    /** List writes under way on this thread (update): a post during one is taken by that write. */
    private val writing = ThreadLocal.withInitial { 0 }

    // The outbox (list.js): events I posted, kept in my list (pst) for EVENT_MAX_AGE, at most SENT_KEPT. After a key
    // change they go out again signed with the new key, with their own id and time (rs: due). Kept here until the next
    // write of the list (post is also called while the list is being written).
    private class Sent(val owner: String, val user: String, val event: JSONObject)
    private const val SENT_KEPT = 300
    private const val SENT_MAX = 16 * 1024
    private val sentEvents = mutableListOf<Sent>()

    private fun keepSent(list: JSONObject, pending: List<Sent>, now: Long = System.currentTimeMillis()) {
        val all = mutableListOf<JSONObject>()
        list.optJSONArray("pst")?.let { a -> for (i in 0 until a.length()) a.optJSONObject(i)?.let { all.add(it) } }
        for (p in pending) if (p.event.toString().length <= SENT_MAX) all.add(JSONObject().put("u", p.user).put("e", p.event))
        val kept = all.filter { (it.optJSONObject("e")?.optDouble("t", 0.0) ?: 0.0) >= now - EVENT_MAX_AGE }.takeLast(SENT_KEPT)
        list.put("pst", JSONArray().also { a -> kept.forEach { a.put(it) } })
    }

    /** Sends the outbox again, signed with the current key (after a key change: list.rs). Returns how many went out. */
    fun resend(c: Ctx): Int = synchronized(resendLock) { resendNow(c) } // once at a time (upkeep after the login, too)

    private val resendLock = Any()

    private fun resendNow(c: Ctx): Int {
        if (readOnly(c)) return 0
        val list = load(c)
        if (!list.optBoolean("rs") && list.optInt("rs", 0) == 0) return 0
        val outbox = arr(list, "pst")
        val found = bundles(c, list, outbox.map { s(it.opt("u")) })
        var sent = 0
        for (x in outbox) {
            val u = s(x.opt("u"))
            val e = x.optJSONObject("e") ?: continue
            val b = found[u]
            if (b == null || b.changed) continue // gone, or a key change of theirs that waits for the user
            try {
                val data = Box.sealSigned(c.keys.identity, b.bundle, "inbox:$u", json(e))
                c.v2("inbox/post", JSONObject().put("user", u).put("data", B64.enc(data)))
                sent++
            } catch (err: Exception) {
                Log.w(TAG, "An event is not sent again", err)
            }
        }
        update(c) { it.remove("rs") }
        return sent
    }

    private fun strList(v: Any?): JSONArray = if (v is JSONArray) v else JSONArray()

    private fun orNull(v: Any?): Any = if (v == null) JSONObject.NULL else v

    /**
     * Merges one event into the list (each one idempotent). sender: the verified sender's id; an event only speaks
     * for its sender. Returns false for events it does not know, which stay in the inbox.
     */
    fun apply(list: JSONObject, e: JSONObject, sender: String): Boolean {
        fun f(k: String) = s(e.opt(k))
        fun push(part: String, o: JSONObject) = list.getJSONArray(part).put(o)
        when (e.optString("type")) {
            "accepted" -> {
                // only through one of my open links that needs no approval, and only for that link's group: else
                // anyone could add themselves as a recipient of any group (they would get its key at the next rotation)
                if (f("r") != sender) return true
                val inv = if (f("inv").isNotEmpty()) find(list, "inv", "id", e.opt("inv")) else null
                if (inv == null || inv.optBoolean("a")) return true
                if (find(list, "out", "m", e.opt("m")) == null) {
                    push("out", JSONObject().put("m", f("m")).put("r", sender).put("g", s(inv.opt("g")))
                        .put("t", "person").put("n", orNull(e.opt("n"))).put("c", f("c")))
                }
                if (inv.optString("kind") == "single") remove(list, "inv", "id", e.opt("inv"))
            }
            "request" -> {
                if (f("r") != sender) return true
                remove(list, "req", "r", sender)
                val inv = if (f("inv").isNotEmpty()) find(list, "inv", "id", e.opt("inv")) else null
                // the group is the link's; a request without a link of mine gets the default group when approved
                val entry = JSONObject().put("r", sender).put("g", if (inv != null) s(inv.opt("g")) else "").put("n", orNull(e.opt("n"))).put("c", f("c"))
                if (f("inv").isNotEmpty()) entry.put("inv", f("inv"))
                e.opt("sb")?.takeIf { it != JSONObject.NULL }?.let { entry.put("sb", it) }
                push("req", entry)
            }
            "shared" -> {
                if (f("o") != sender) return true
                val sent = find(list, "sent", "o", sender)
                val known = find(list, "in", "m", e.opt("m"))
                if (known == null) {
                    val entry = JSONObject().put("m", f("m")).put("o", sender).put("c", f("c"))
                    sent?.optJSONArray("b")?.let { entry.put("b", Json.copy(it)) }
                    dataRequest(e.opt("dr"))?.let { entry.put("dr", it) } // the answer to a data request of mine (§7.14)
                    push("in", entry)
                } else if (known.optString("o") == sender) {
                    dataRequest(e.opt("dr"))?.let { known.put("dr", it) } // answered again: the new field mapping
                }
                // a share-back I offered with my request: the approver may now add itself as its recipient (out_added)
                if (sent != null && s(sent.opt("sg")).isNotEmpty() && find(list, "sbw", "o", sender) == null) {
                    push("sbw", JSONObject().put("o", sender).put("g", s(sent.opt("sg"))).put("c", f("c")))
                }
                remove(list, "sent", "o", sender)
            }
            "out_added" -> {
                // only the share-back I offered to this person, for the group I offered
                if (f("r") != sender) return true
                val offered = find(list, "sbw", "o", sender) ?: return true
                remove(list, "sbw", "o", sender)
                if (find(list, "out", "m", e.opt("m")) == null) {
                    push("out", JSONObject().put("m", f("m")).put("r", sender).put("g", s(offered.opt("g"))).put("t", "person").put("n", orNull(e.opt("n"))).put("c", f("c")))
                }
            }
            "left" -> {
                val entry = find(list, "out", "m", e.opt("m"))
                if (entry != null && entry.optString("r") == sender) {
                    Alias.retire(list, entry) // its individual mail addresses stay known as retired (list.ald)
                    remove(list, "out", "m", e.opt("m"))
                }
            }
            "removed" -> {
                // a customer ended the connection to me, a company (§7.14): the company portal confirms the notice
                val entry = find(list, "in", "m", e.opt("m"))
                if (entry != null && entry.optString("o") == sender) {
                    remove(list, "in", "m", e.opt("m"))
                    if (list.opt("nts") !is JSONArray) list.put("nts", JSONArray())
                    val ref = entry.optJSONObject("dr")?.opt("ref") ?: JSONObject.NULL
                    push("nts", JSONObject().put("m", s(entry.opt("m"))).put("o", sender).put("ref", ref).put("c", java.time.Instant.now().toString()))
                }
            }
            "request_closed" -> if (f("o") == sender) remove(list, "sent", "o", sender)
            "request_withdrawn" -> if (f("r") == sender) remove(list, "req", "r", sender)
            "pb_request" -> {
                if (f("r") != sender) return true
                retain(list, "pbr") { !(s(it.opt("pb")) == f("pb") && s(it.opt("r")) == sender) }
                push("pbr", JSONObject().put("pb", f("pb")).put("r", sender).put("nm", f("nm")).put("mail", f("mail")).put("fp", f("fp"))
                    .put("l", f("l")).put("n", f("n")).put("c", f("c")))
            }
            "pb_cancelled" -> if (f("r") == sender) retain(list, "pbr") { !(s(it.opt("pb")) == f("pb") && s(it.opt("r")) == sender) }
            "pb_joined" -> {
                val entry = find(list, "pb", "id", e.opt("pb"))
                if (entry != null && entry.optString("st") == "pending" && entry.optString("by") == sender) {
                    entry.put("st", "active").put("s", f("s")).put("p", f("p")).put("sg", 1)
                }
            }
            "pb_rejected", "pb_removed" -> {
                val entry = find(list, "pb", "id", e.opt("pb")) ?: return true
                if (entry.optString("st") == "pending") {
                    if (entry.optString("by") == sender) remove(list, "pb", "id", e.opt("pb"))
                } else if (e.optString("type") == "pb_removed") entry.put("chk", 1)
            }
            "dlg_request" -> {
                if (f("r") != sender) return true
                remove(list, "dlr", "r", sender)
                push("dlr", JSONObject().put("r", sender).put("nm", f("nm")).put("mail", f("mail")).put("fp", f("fp"))
                    .put("p", strList(e.opt("p"))).put("exp", exp(e)).put("c", f("c")))
            }
            "dlg_cancelled" -> if (f("r") == sender) remove(list, "dlr", "r", sender)
            "dlg_granted" -> {
                val entry = find(list, "dla", "u", sender)
                if (entry != null && f("u") == sender) entry.put("st", "active").put("id", f("id")).put("nm", f("nm")).put("p", strList(e.opt("p"))).put("exp", exp(e))
            }
            "dlg_rejected" -> if (f("u") == sender) remove(list, "dla", "u", sender)
            "dlg_changed" -> {
                val entry = find(list, "dla", "id", e.opt("id"))
                if (entry != null && entry.optString("u") == sender) entry.put("p", strList(e.opt("p"))).put("exp", exp(e))
            }
            "dlg_removed" -> {
                val entry = find(list, "dla", "id", e.opt("id"))
                if (entry != null && entry.optString("u") == sender) remove(list, "dla", "id", e.opt("id"))
            }
            "dlg_left" -> {
                val entry = find(list, "dlg", "id", e.opt("id"))
                if (entry != null && entry.optString("u") == sender) remove(list, "dlg", "id", e.opt("id"))
            }
            "pb_left", "pb_label" -> {
                val type = e.optString("type")
                retain(list, "pbx") { !(s(it.opt("pb")) == f("pb") && s(it.opt("r")) == sender && it.optString("t") == type) }
                push("pbx", JSONObject().put("pb", f("pb")).put("r", sender).put("t", type).put("s", f("s")).put("l", f("l")))
            }
            else -> return false
        }
        return true
    }

    /** e.exp || null, as the web keeps it. */
    private fun exp(e: JSONObject): Any {
        val v = e.opt("exp")
        return if (v == null || v == JSONObject.NULL || v == "" || v == 0 || v == false) JSONObject.NULL else v
    }

    /** Opens the inbox entries and merges them; returns the ids to delete with the next write. */
    private fun merge(c: Ctx, list: JSONObject, inbox: JSONArray?): List<Any> {
        class Entry(val id: Any, val opened: OpenedBox, val event: JSONObject)
        val opened = ArrayList<Entry>()
        val applied = ArrayList<Any>()
        for (entry in Json.objects(inbox)) {
            try {
                val o = openBox(c, list, "inbox:${c.userId}", B64.dec(entry.getString("data")))
                opened.add(Entry(entry.get("id"), o, parse(o.opened.plaintext())))
            } catch (e: Exception) {
                Log.w(TAG, "An inbox entry is not readable, dropped", e)
                applied.add(entry.get("id"))
            }
        }
        val senders = bundles(c, list, opened.map { s(it.event.opt("f")) })
        for (x in opened) {
            val from = s(x.event.opt("f"))
            val sender = senders[from]
            if (sender?.changed == true) continue // a changed key: kept until the user confirms it
            try {
                if (sender == null) throw IllegalStateException("unknown sender")
                x.opened.opened.verifiedBy(sender.bundle, "inbox:${c.userId}", x.opened.fp)
            } catch (e: Exception) {
                Log.w(TAG, "An inbox entry is not from its sender, dropped", e)
                applied.add(x.id)
                continue
            }
            if (!fresh(list, x.event)) {
                Log.w(TAG, "An inbox entry was merged before or is too old, dropped")
                applied.add(x.id)
                continue
            }
            if (apply(list, x.event, from)) {
                remember(list, x.event)
                applied.add(x.id)
            }
        }
        return applied
    }

    // Replays (security review #30, list.js): events carry a random id and the sender's time; the list keeps the ids
    // of those merged in the last EVENT_MAX_AGE (at most EVENTS_KEPT, the oldest go and raise the floor evf). Events
    // without id are refused.
    private val RANDOM = java.security.SecureRandom()
    const val EVENT_MAX_AGE = 180L * 86400000
    const val EVENTS_KEPT = 1000

    /** False for an event seen before, too old, or without id. */
    fun fresh(list: JSONObject, event: JSONObject, now: Long = System.currentTimeMillis()): Boolean {
        if (!event.has("i") || event.isNull("i")) return false
        val i = s(event.opt("i"))
        val t = event.optDouble("t", Double.NaN)
        if (i.isEmpty() || t.isNaN() || t.isInfinite()) return false
        if (list.optJSONObject("ev")?.has(i) == true) return false
        return t >= now - EVENT_MAX_AGE && t > list.optDouble("evf", 0.0)
    }

    /** Notes a merged event; forgets old ones. */
    fun remember(list: JSONObject, event: JSONObject, now: Long = System.currentTimeMillis()) {
        val ev = list.optJSONObject("ev") ?: JSONObject()
        if (event.has("i") && !event.isNull("i")) ev.put(s(event.opt("i")), minOf(event.optDouble("t").toLong(), now))
        val entries = ev.keys().asSequence().map { it to ev.optLong(it) }.filter { it.second >= now - EVENT_MAX_AGE }
            .sortedBy { it.second }.toMutableList()
        var floor = list.optDouble("evf", 0.0).toLong()
        while (entries.size > EVENTS_KEPT) floor = maxOf(floor, entries.removeAt(0).second)
        if (floor > 0) list.put("evf", floor)
        list.put("ev", JSONObject().also { o -> entries.forEach { o.put(it.first, it.second) } })
    }

    // ------------------------------------------------------------------ load and write

    /** Opens the list; an older one than this device has seen, or none after there was one, is refused (ListMarks). */
    private fun openList(c: Ctx, r: JSONObject): JSONObject {
        val mark = ListMarks.get(c)
        val data = Json.str(r, "data")
        if (data == null) {
            if (mark != null) throw refuse(409, "list_rollback") // there was a list: it must not vanish
            return normalized(JSONObject())
        }
        val key = AccountKeys.derive(c.keys.accountKey, "connections")
        val list = normalized(parse(Aead.open(key, B64.dec(data), Tokens.listAad(c.userId))))
        val lv = (list.opt("lv") as? Number)?.toLong() ?: 0L
        if (mark != null && lv < mark) throw refuse(409, "list_rollback")
        ListMarks.raise(c, lv)
        return list
    }

    private fun sealList(c: Ctx, list: JSONObject): String {
        val key = AccountKeys.derive(c.keys.accountKey, "connections")
        list.put("lv", ((list.opt("lv") as? Number)?.toLong() ?: 0L) + 1)
        return B64.enc(Aead.seal(key, json(list), Tokens.listAad(c.userId)))
    }

    // Own contacts seen carrying their address books (b, Own.contactBooks; docs/local-proxy-draft.md §11.2), per
    // account: their entries in the list's ob (the earlier form) go on the next write, as the web's list.js does.
    private val withBooks = java.util.concurrent.ConcurrentHashMap<String, MutableSet<String>>()

    /** Notes own contacts that carry their address books themselves (Own, after reading or writing them). */
    fun noteConverted(c: Ctx, ids: Collection<String>) {
        if (ids.isEmpty()) return
        withBooks.getOrPut(c.userId) { java.util.concurrent.ConcurrentHashMap.newKeySet() }.addAll(ids)
    }

    /** Drops the ob entries of own contacts noted as carrying b; true if the list changed. */
    private fun dropConverted(c: Ctx, list: JSONObject): Boolean {
        val ob = list.optJSONObject("ob") ?: return false
        val seen = withBooks[c.userId] ?: return false
        var changed = false
        for (id in ob.keys().asSequence().toList()) if (id in seen) {
            ob.remove(id)
            changed = true
        }
        return changed
    }

    /** True if this session may write the list and own contacts (not while acting with view only). */
    fun canWrite(c: Ctx): Boolean = !readOnly(c)

    /** Changes the list (after merging the inbox): compare-and-set, retried. */
    /** Permissions that may write the list while acting (the server's E2eDelegations.LIST_WRITERS). */
    private val LIST_WRITERS = setOf("answer", "profile", "groups", "invite", "connections", "contacts", "access")

    /** True while acting with view only: the list is read, never written (security review #8). */
    private fun readOnly(c: Ctx): Boolean {
        val acting = c.acting ?: return false
        return Json.strings(acting.optJSONArray("permissions")).none { it in LIST_WRITERS }
    }

    fun update(c: Ctx, change: ((JSONObject) -> Unit)?): JSONObject {
        if (readOnly(c)) throw refuse(403, "not_permitted")
        writing.set(writing.get() + 1)
        try {
            return write(c, change)
        } finally {
            writing.set(writing.get() - 1)
        }
    }

    private fun write(c: Ctx, change: ((JSONObject) -> Unit)?): JSONObject {
        repeat(10) {
            val r = c.v2("list/get")
            val list = openList(c, r)
            val applied = merge(c, list, r.optJSONArray("inbox"))
            normalizeBooks(list)
            change?.invoke(list)
            normalizeBooks(list) // new connections get their address books
            // only this account's: a delegate posts for the account it acts for, and for itself
            val pending = synchronized(sentEvents) { sentEvents.filter { it.owner == c.userId } }
            keepSent(list, pending)
            dropSeeds(list) // no identity seeds in the list (oxk instead, proxy review P1)
            dropConverted(c, list) // own contacts that carry their address books (b) themselves
            val w = c.v2("list/put", JSONObject().put("data", sealList(c, list)).put("version", r.optLong("version", 0)).put("applied", Json.array(applied)))
            val rc = w.optInt("rc", -1)
            if (rc == 0) {
                synchronized(sentEvents) { sentEvents.removeAll(pending) }
                ListMarks.raise(c, list.getLong("lv"))
                return list
            }
            if (rc != CHANGED) throw refuse(409, "conflict")
        }
        throw refuse(409, "conflict")
    }

    /** The list with the inbox merged (written back only if there was something to merge). */
    fun load(c: Ctx): JSONObject {
        val r = c.v2("list/get")
        val inbox = r.optJSONArray("inbox")
        if (inbox == null || inbox.length() == 0) {
            val list = openList(c, r)
            if (!needsBooks(list) && !hasSeeds(list)) return list
        }
        if (readOnly(c)) {
            // merged here for reading; the inbox stays for the owner and those who may write
            val list = openList(c, r)
            merge(c, list, inbox)
            normalizeBooks(list)
            return list
        }
        return update(c, null)
    }

    // ------------------------------------------------------------------ accounts that are gone

    fun goneUsers(c: Ctx, ids: Collection<String?>): Set<String> {
        val wanted = ids.filterNotNull().filter { it.isNotEmpty() }.distinct()
        if (wanted.isEmpty()) return emptySet()
        return Json.strings(c.v2("keys", JSONObject().put("ids", Json.array(wanted))).optJSONArray("gone")).toSet()
    }

    /** Drops what points at deleted accounts (see list.js forgetGone); my own shares to them are revoked. */
    fun forgetGone(c: Ctx): Set<String> {
        val list = load(c)
        fun ids(part: String, field: String) = arr(list, part).map { s(it.opt(field)) }
        val gone = goneUsers(c, ids("out", "r") + ids("in", "o") + ids("req", "r") + ids("sent", "o") + ids("dlg", "u") +
            ids("dlr", "r") + ids("dla", "u") + ids("pb", "by"))
        if (gone.isEmpty()) return gone
        for (e in arr(list, "out")) if (s(e.opt("r")) in gone) runCatching { c.v2("mailboxes/revoke", JSONObject().put("id", e.opt("m"))) }
        update(c) { l ->
            fun keep(part: String, field: String) = retain(l, part) { s(it.opt(field)) !in gone }
            for (e in arr(l, "out")) if (s(e.opt("r")) in gone) Alias.retire(l, e)
            keep("out", "r"); keep("in", "o"); keep("req", "r"); keep("sent", "o")
            keep("dlg", "u"); keep("dlr", "r"); keep("dla", "u")
            retain(l, "pb") { it.optString("st") != "pending" || s(it.opt("by")) !in gone }
        }
        return gone
    }
}
