package monster.mycontact.business

import monster.mycontact.android.e2e.B64
import monster.mycontact.android.e2e.Ctx
import monster.mycontact.android.e2e.Json
import monster.mycontact.android.e2e.Lists
import monster.mycontact.android.e2e.Log
import monster.mycontact.android.e2e.Verify
import monster.mycontact.crypto.Aead
import monster.mycontact.crypto.Tokens
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * The cards a company receives (PROTOCOL.md §8), stricter than the app's Sharing.incomingViews: a mailbox key counts
 * only if the customer signed it with their pinned key (§8.3), never the company's own identities and never an
 * unsigned converted key. Each customer is checked on their own: one that does not check out (a key of the wrong
 * shape, a view that does not open) is reported as unavailable and does not stop the others.
 *
 * Individual mail addresses (PROTOCOL.md §8.3, alias-mail-draft §3): the view holds an aliased mail entry as
 * {id, t, al: 1} without its address; the customer's mailbox key carries it in pa = {entry id: {a, vf}}, and [merge]
 * fills it in. An aliased entry without its pa is left out. The app does this in its own client code; until the shared
 * e2e code knows pa, it is done here.
 */
internal object BusinessViews {
    private const val TAG = "monster-business"

    /** One customer of the list's in: the entry, the owner's id and the card (null while unavailable). */
    class Received(val entry: JSONObject, val owner: String, val contact: JSONObject?)

    /** The checked group key of a mailbox: {k, kv, p}, and pa (this customer's own addresses for the company, or null). */
    private class GroupKey(val key: ByteArray, val version: Int, val view: String, val pa: JSONObject?)

    /** The longest address taken from pa (RFC 5321 allows 254). */
    private const val MAX_ADDRESS = 320

    private fun s(v: Any?): String = if (v == null || v == JSONObject.NULL) "" else v.toString()

    fun read(c: Ctx, list: JSONObject): List<Received> {
        val entries = Lists.arr(list, "in")
        if (entries.isEmpty()) return emptyList()
        val sync = c.v2("sync", JSONObject().put("mailboxes", Json.array(entries.map { JSONObject().put("m", it.opt("m")) })))
        val active = HashMap<String, JSONObject>()
        for (u in Json.objects(sync.optJSONArray("upserts"))) active[s(u.opt("mailbox"))] = u
        val owners = Lists.bundles(c, list, entries.map { Json.str(it, "o") })
        val keys = HashMap<String, GroupKey>()
        for (entry in entries) {
            val m = s(entry.opt("m"))
            val up = active[m] ?: continue
            val owner = Json.str(entry, "o") ?: continue
            try {
                val b = owners[owner] ?: throw SecurityException("the customer's key is not known")
                if (b.changed) throw SecurityException("the customer's key changed and is not confirmed")
                keys[m] = Json.guarded { groupKey(c, list, m, up, b) }
            } catch (e: Exception) {
                Log.w(TAG, "A mailbox key does not open", e)
            }
        }
        val ids = keys.values.map { it.view }.distinct()
        val views = if (ids.isEmpty()) JSONObject() else c.v2("views/read", JSONObject().put("ids", Json.array(ids))).optJSONObject("views") ?: JSONObject()
        val out = ArrayList<Received>()
        for (entry in entries) {
            val m = s(entry.opt("m"))
            if (active[m] == null) continue // the mailbox is gone: no longer a customer
            val key = keys[m]
            var contact: JSONObject? = null
            if (key != null) {
                try {
                    val view = views.optJSONObject(key.view)
                    if (view != null && (view.opt("keyVersion") as? Number)?.let { it is Int && it == key.version } == true) {
                        contact = Json.guarded {
                            // Lists.parse refuses a view nested deeper than Json.MAX_DEPTH (M1, M7)
                            val opened = Lists.parse(Aead.open(key.key, B64.dec(view.getString("data")), Tokens.viewAad(UUID.fromString(key.view), key.version)))
                            opened.optJSONObject("c")?.let { merge(it, key.pa) }
                        }
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "A view does not open", e)
                }
            }
            out.add(Received(entry, s(entry.opt("o")), contact))
        }
        return out
    }

    /** Opens a mailbox key: signed by the customer's pinned key, of the shape {k: base64, kv: int, p: view id}. */
    private fun groupKey(c: Ctx, list: JSONObject, mailbox: String, upsert: JSONObject, owner: Lists.Bundle): GroupKey {
        val context = "mailbox:$mailbox"
        val wrapped = Json.str(upsert, "wrappedKey") ?: throw SecurityException("no mailbox key")
        val o = Lists.openBox(c, list, context, B64.dec(wrapped))
        if (!o.opened.signed()) throw SecurityException("unsigned mailbox key")
        val key = Lists.parse(o.opened.verifiedBy(owner.bundle, context, o.fp))
        val k = B64.dec(Json.str(key, "k") ?: throw SecurityException("a mailbox key without k"))
        if (k.size != 32) throw SecurityException("a mailbox key of the wrong length")
        val kv = when (val v = key.opt("kv")) {
            null -> 1
            is Int -> v
            else -> throw SecurityException("a mailbox key version that is not a number")
        }
        if (kv < 1) throw SecurityException("a mailbox key version below 1")
        val p = Json.str(key, "p") ?: throw SecurityException("a mailbox key without its view")
        UUID.fromString(p) // a view id is a UUID
        val pa = when (val v = key.opt("pa")) {
            null, JSONObject.NULL -> null
            is JSONObject -> v
            else -> throw SecurityException("a mailbox key whose pa is not an object")
        }
        return GroupKey(k, kv, p, pa)
    }

    /**
     * Fills in the aliased mail entries of the card ({id, t, al: 1}) from [pa]: a, and vf (at most 5, the three strings
     * only; none if pa has none). An aliased entry with no usable pa entry (none, no address) is left out, not shown
     * empty. Other entries stay as they are, whatever pa says about them.
     */
    fun merge(card: JSONObject, pa: JSONObject?): JSONObject {
        val mails = card.optJSONArray("m") ?: return card
        val out = JSONArray()
        for (i in 0 until mails.length()) {
            val e = mails.opt(i)
            if (e !is JSONObject || !aliased(e)) {
                out.put(e)
                continue
            }
            val id = e.opt("id")?.takeIf { it != JSONObject.NULL }?.toString() ?: continue
            val own = pa?.opt(id) as? JSONObject ?: continue
            val a = own.opt("a") as? String ?: continue
            if (a.isBlank() || a.length > MAX_ADDRESS) continue
            e.put("a", a)
            val vf = Verify.cleanVf(own.opt("vf"))
            if (vf != null) e.put("vf", vf) else e.remove("vf")
            out.put(e)
        }
        card.put("m", out)
        return card
    }

    /** al: 1 marks an entry whose address comes from the mailbox key. */
    private fun aliased(e: JSONObject): Boolean = (e.opt("al") as? Number)?.let { it is Int && it == 1 } == true
}
