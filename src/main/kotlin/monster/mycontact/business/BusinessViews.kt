package monster.mycontact.business

import monster.mycontact.android.e2e.B64
import monster.mycontact.android.e2e.Ctx
import monster.mycontact.android.e2e.Json
import monster.mycontact.android.e2e.Lists
import monster.mycontact.android.e2e.Log
import monster.mycontact.crypto.Aead
import monster.mycontact.crypto.Tokens
import org.json.JSONObject
import java.util.UUID

/**
 * The cards a company receives (PROTOCOL.md §8), stricter than the app's Sharing.incomingViews: a mailbox key counts
 * only if the customer signed it with their pinned key (§8.3), never the company's own identities and never an
 * unsigned converted key. Each customer is checked on their own: one that does not check out (a key of the wrong
 * shape, a view that does not open) is reported as unavailable and does not stop the others.
 */
internal object BusinessViews {
    private const val TAG = "monster-business"

    /** One customer of the list's in: the entry, the owner's id and the card (null while unavailable). */
    class Received(val entry: JSONObject, val owner: String, val contact: JSONObject?)

    /** The checked group key of a mailbox: {k, kv, p}. */
    private class GroupKey(val key: ByteArray, val version: Int, val view: String)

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
                keys[m] = groupKey(c, list, m, up, b)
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
                        val opened = Lists.parse(Aead.open(key.key, B64.dec(view.getString("data")), Tokens.viewAad(UUID.fromString(key.view), key.version)))
                        contact = opened.optJSONObject("c")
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
        return GroupKey(k, kv, p)
    }
}
