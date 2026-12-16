package monster.mycontact.business

import org.json.JSONArray
import org.json.JSONObject

/**
 * One field of a data request and how the customer answered it.
 *
 * @property type the field's type: name, company, mail, phone, address or birthday
 * @property entry the answering entry of [Customer.contact]: "n" for the name, an entry's id, or null (declined)
 * @property level the entry's level when the customer answered, as the customer's client says (0 none, 1 mail address confirmed by code,
 *   2 German eID or the EU VAT register); nobody else vouches for it: where a level matters, use [verified]
 * @property status "ok", "unverified" (below the level the request asked for) or "declined", as the customer's client says
 * @property verified the level the entry has now, checked on this machine against the attestations it carries
 */
class Field(val type: String, val entry: String?, val level: Int, val status: String, val verified: Int) {
    fun toJson(): JSONObject = JSONObject().put("t", type).put("e", entry ?: JSONObject.NULL).put("l", level).put("s", status).put("verified", verified)
}

/**
 * A customer who answered one of the company's data requests.
 *
 * @property userId the customer's account (stable; use it as the key in your systems)
 * @property since when the customer started sharing (ISO 8601)
 * @property request the data request answered (one of your account: looked up), and [ref] its reference (your own, e.g. a customer
 *   number) as the customer's answer names it. The answer is signed by the customer only: the server does not check that the
 *   reference is the one you handed out, so match it against your records before you attach the data to them
 * @property contact the customer's current card as JSON (n name, m mails, p phones, a addresses, e events; sm, im, ba,
 *   pa, pk when the customer shows them to the company's group), or null
 *   while it cannot be read (the customer's key changed and is not confirmed yet, or the view is not there)
 */
class Customer(val userId: String, val since: String?, val request: String?, val ref: String?, val fields: List<Field>, val contact: JSONObject?) {
    /** The entry answering this field: the name object, or the mail/phone/address/event with its id; null if none. */
    fun entry(field: Field): JSONObject? {
        val c = contact ?: return null
        val id = field.entry ?: return null
        if (id == "n") return c.optJSONObject("n")
        for (list in listOf("m", "p", "a", "e")) {
            val a = c.optJSONArray(list) ?: continue
            for (i in 0 until a.length()) {
                val e = a.optJSONObject(i) ?: continue
                if (e.opt("id")?.toString() == id) return e
            }
        }
        return null
    }

    fun toJson(): JSONObject = JSONObject().put("userId", userId).put("since", since ?: JSONObject.NULL).put("request", request ?: JSONObject.NULL)
        .put("ref", ref ?: JSONObject.NULL).put("fields", JSONArray(fields.map { it.toJson() })).put("contact", contact ?: JSONObject.NULL)
}

/**
 * A customer who stopped sharing. Delete their data unless the law requires you to keep them; the customer's log
 * shows when you were told (the notice is confirmed by the pull that returns it, or by [MonsterBusiness.confirmRemovals]).
 *
 * @property mailbox the notice's mailbox, which identifies it for [MonsterBusiness.confirmRemovals] (not in the JSON)
 */
class Removal @JvmOverloads constructor(val userId: String, val ref: String?, val at: String?, val mailbox: String? = null) {
    fun toJson(): JSONObject = JSONObject().put("userId", userId).put("ref", ref ?: JSONObject.NULL).put("at", at ?: JSONObject.NULL)
}

/**
 * A value a customer withdrew (PROTOCOL.md §8.1): it was in the customer's card at the previous pull and is not now, or
 * the customer gave you a new individual mail address. The business terms ask you to delete it within the agreed time.
 *
 * @property kind "m" mail, "p" phone, "a" address, "e" event, "sm" social media profile, "im" messenger, "ba" bank
 *   account, "pa" payment handle, "pk" public key, "lg" language, "bk" booking link, "tx" business identifier, "rl" relation,
 *   "wl" wishlist link, "sz" size (by the entry's id) or "n" a part of the name (id: the
 *   part's letter, g f m p s c)
 * @property reason "removed", or "replaced" for an individual mail address (al: 1) the customer replaced by a new one
 * @property address the old address of a replaced individual mail address (the one to delete), else null
 * @property at the time of the pull that noticed it
 */
class Withdrawn(val userId: String, val kind: String, val id: String, val reason: String, val address: String?, val at: String?) {
    fun toJson(): JSONObject = JSONObject().put("userId", userId).put("kind", kind).put("id", id).put("reason", reason)
        .also { if (address != null) it.put("address", address) }.put("at", at ?: JSONObject.NULL)
}

/**
 * What [MonsterBusiness.pull] returns: all customers now, those who stopped sharing and are not confirmed yet, and the
 * values customers withdrew since the previous pull whose state was saved.
 */
class Pull @JvmOverloads constructor(val at: String, val customers: List<Customer>, val removed: List<Removal>,
                                     val withdrawn: List<Withdrawn> = emptyList()) {
    /** The state to keep once this pull is handed over (Withdrawals.next); saved by the pull or by confirmRemovals. */
    internal var state: JSONObject? = null

    /** The same JSON as the command line prints (and as the Python package). */
    fun toJson(): JSONObject = JSONObject().put("at", at).put("customers", JSONArray(customers.map { it.toJson() }))
        .put("removed", JSONArray(removed.map { it.toJson() })).put("withdrawn", JSONArray(withdrawn.map { it.toJson() }))
}
