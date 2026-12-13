package monster.mycontact.android.e2e

import monster.mycontact.crypto.Identity
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.text.Normalizer
import java.util.Base64
import java.util.Locale

/**
 * Verification (docs/e2e-spec.md §7.13 in the API repo): attestations the server signed for values it checked itself
 * (a mail address it sent a code to, the eID's data, a company name from VIES). They sit on the entry they are about as
 * vf: [{st, sg, s}]; the same as the web's src/e2e/verify.js and matchkeys.js, checked with dev/verify-vectors.json.
 *
 * Statements are version 2 (security review B1): {at,h,iss,l,m,t,u,v:2}, u the account whose data was checked. A mark
 * holds only on that account's data (owner): copying values and vf onto another account's card gives no mark. Version 1
 * (without u) is no longer accepted.
 */
object Verify {
    const val MAX = 5
    private const val CONTEXT = "monster-attestation"
    val TYPES = listOf("mail", "name", "birthday", "address", "company")

    private val STR = Regex("str\\.?(?!\\p{L})")
    private val MARKS = Regex("\\p{M}+")
    private val OTHER = Regex("[^\\p{L}\\p{N}]+")

    /** N(x): the form two spellings of the same value share. */
    fun norm(x: String?): String {
        if (x == null) return ""
        var s = Normalizer.normalize(x, Normalizer.Form.NFKC).lowercase(Locale.ROOT)
        s = s.replace("ä", "ae").replace("ö", "oe").replace("ü", "ue").replace("ß", "ss")
        s = MARKS.replace(Normalizer.normalize(s, Normalizer.Form.NFD), "")
        s = STR.replace(s, "strasse")
        return OTHER.replace(s, "")
    }

    fun mailKey(a: String?) = (a ?: "").trim().lowercase(Locale.ROOT)
    fun nameKey(g: String?, f: String?) = norm((g ?: "").trim().split(Regex("\\s+"))[0]) + "|" + norm(f)
    fun addressKey(s: String?, pc: String?, c: String?) = norm(s) + "|" + norm(pc) + "|" + norm(c)

    private fun str(o: JSONObject?, k: String): String? = o?.optString(k, "")?.takeIf { it.isNotEmpty() && o.opt(k) != JSONObject.NULL }

    /** The match key of a value of this type as a profile or view holds it (null: nothing to attest). */
    fun keyOf(type: String, value: JSONObject?): String? = when (type) {
        "mail" -> str(value, "a")?.let { mailKey(it) }
        "name" -> if (str(value, "g") != null && str(value, "f") != null) nameKey(str(value, "g"), str(value, "f")) else null
        "birthday" -> str(value, "d")?.takeIf { Regex("^\\d{4}-\\d{2}-\\d{2}$").matches(it) }
        "address" -> if (str(value, "s") != null && str(value, "c") != null) addressKey(str(value, "s"), str(value, "pc"), str(value, "c")) else null
        "company" -> str(value, "c")?.let { norm(it) }
        else -> null
    }

    fun hash(type: String, salt: String, key: String): String =
        Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest("monster-vf-v1\n$type\n$salt\n$key".toByteArray(Charsets.UTF_8)))

    /** The statement's fields, or null if it is not one, or not about the account [owner] (B1). */
    fun parse(st: String?, owner: String?): JSONObject? = try {
        JSONObject(st ?: "").takeIf {
            it.opt("v") == 2 && it.opt("t") is String && it.opt("h") is String && it.opt("u") is String && owner != null && it.getString("u") == owner
        }
    } catch (_: Exception) {
        null
    }

    /** vf from untrusted JSON: at most MAX, the three strings only. */
    fun cleanVf(raw: Any?): JSONArray? {
        val a = raw as? JSONArray ?: return null
        val out = JSONArray()
        for (i in 0 until a.length()) {
            if (out.length() >= MAX) break
            val v = a.optJSONObject(i) ?: continue
            val st = v.opt("st") as? String ?: continue
            val sg = v.opt("sg") as? String ?: continue
            val s = v.opt("s") as? String ?: continue
            if (st.length > 1000 || sg.length > 6000 || s.length > 64) continue
            out.put(JSONObject().put("st", st).put("sg", sg).put("s", s))
        }
        return if (out.length() > 0) out else null
    }

    /** Where attestations of a type sit in a profile: the entries (or the name object). */
    private fun places(profile: JSONObject, type: String): List<JSONObject> = when (type) {
        "mail" -> Json.objects(profile.optJSONArray("m"))
        "address" -> Json.objects(profile.optJSONArray("a"))
        "birthday" -> Json.objects(profile.optJSONArray("e")).filter { it.optString("t") == "Birthday" }
        "name", "company" -> listOfNotNull(profile.optJSONObject("n"))
        else -> emptyList()
    }

    /**
     * Drops attestations whose value changed, and those not about this account (owner: its id), before saving
     * (the owner's client; recipients check anyway).
     */
    fun prune(profile: JSONObject, owner: String): JSONObject {
        val holders = LinkedHashSet<JSONObject>()
        for (type in TYPES) holders.addAll(places(profile, type))
        for (holder in holders) {
            val vf = holder.optJSONArray("vf") ?: continue
            val keep = JSONArray()
            for (v in Json.objects(vf)) {
                val st = parse(v.optString("st"), owner) ?: continue
                val type = st.getString("t")
                if (holder !in places(profile, type)) continue
                val key = keyOf(type, holder) ?: continue
                if (hash(type, v.optString("s"), key) == st.getString("h")) keep.put(v)
            }
            if (keep.length() > 0) holder.put("vf", keep) else holder.remove("vf")
        }
        return profile
    }

    /**
     * Attaches the attestations of a result to the entries they fit: the types attached. An attestation replaces an
     * older one of the same type and method on that entry. owner: the account the profile belongs to (statements about
     * another account are left out).
     */
    fun attach(profile: JSONObject, attestations: JSONArray?, owner: String): Pair<List<String>, List<JSONObject>> {
        val attached = mutableListOf<String>()
        val unmatched = mutableListOf<JSONObject>()
        for (a in Json.objects(attestations)) {
            val st = parse(a.optString("st"), owner) ?: continue
            val type = a.optString("t")
            val key = when (type) {
                "mail" -> mailKey(a.optString("value"))
                "birthday" -> a.optString("value")
                "company" -> norm(a.optString("value"))
                else -> keyOf(type, a.optJSONObject("value"))
            }
            val fits = places(profile, type).filter { keyOf(type, it) == key }
            if (fits.isEmpty()) {
                unmatched.add(a)
                continue
            }
            for (holder in fits) {
                val others = Json.objects(holder.optJSONArray("vf")).filter { v ->
                    val s = parse(v.optString("st"), owner)
                    !(s != null && s.optString("t") == st.optString("t") && s.optString("m") == st.optString("m"))
                }
                val vf = JSONArray().put(JSONObject().put("st", a.getString("st")).put("sg", a.getString("sg")).put("s", a.getString("s")))
                others.take(MAX - 1).forEach { vf.put(it) }
                holder.put("vf", vf)
            }
            attached.add(type)
        }
        return attached to unmatched
    }

    /** Takes a checked value over into the profile (replacing the first address), then attaches it. */
    fun adopt(profile: JSONObject, a: JSONObject, owner: String) {
        when (a.optString("t")) {
            "name" -> {
                val n = profile.optJSONObject("n") ?: JSONObject().also { profile.put("n", it) }
                val v = a.getJSONObject("value")
                n.put("g", v.getString("g")).put("f", v.getString("f"))
            }
            "company" -> (profile.optJSONObject("n") ?: JSONObject().also { profile.put("n", it) }).put("c", a.getString("value"))
            "birthday" -> {
                val list = profile.optJSONArray("e") ?: JSONArray().also { profile.put("e", it) }
                val e = Json.objects(list).firstOrNull { it.optString("t") == "Birthday" }
                if (e != null) e.put("d", a.getString("value")) else list.put(JSONObject().put("t", "Birthday").put("d", a.getString("value")))
            }
            "address" -> {
                val v = a.getJSONObject("value")
                val list = profile.optJSONArray("a") ?: JSONArray().also { profile.put("a", it) }
                val target = list.optJSONObject(0) ?: JSONObject().put("t", "Home").also { list.put(it) }
                target.put("s", v.getString("s")).put("pc", v.getString("pc")).put("c", v.getString("c"))
            }
        }
        attach(profile, JSONArray().put(a), owner)
    }

    // ------------------------------------------------------------------ checking

    class Mark(val type: String, val method: String, val level: Int, val at: String)

    @Volatile private var key: Identity.PublicBundle? = null
    private val checked = java.util.concurrent.ConcurrentHashMap<String, Boolean>()

    /**
     * The server's attestation key from GET /api/verify/key ({bundle, fp}); cached. Its fingerprint must be one of the
     * pinned ones (Pins.attestationFps, security review B19), not only the one in the same answer. It also signs the
     * company statements (Business.checkStatement).
     */
    fun attestationKey(fetch: (String) -> ByteArray): Identity.PublicBundle {
        key?.let { return it }
        val r = JSONObject(String(fetch("/api/verify/key"), Charsets.UTF_8))
        val bundle = Identity.PublicBundle(Base64.getDecoder().decode(r.getString("bundle")))
        val fp = Base64.getEncoder().encodeToString(bundle.fingerprint())
        if (fp != r.getString("fp") || fp !in Pins.attestationFps) throw SecurityException("attestation key")
        key = bundle
        return bundle
    }

    /**
     * The checked statements of a value (empty if none holds). owner: the account the value belongs to (own profile:
     * my id; a received contact: its owner; a data-request answer: the answering account); null: nothing holds.
     * Blocking (it may fetch the key once).
     */
    fun marks(type: String, value: JSONObject?, owner: String?, fetch: (String) -> ByteArray): List<Mark> {
        val vf = value?.optJSONArray("vf") ?: return emptyList()
        val key = keyOf(type, value) ?: return emptyList()
        val out = mutableListOf<Mark>()
        for (v in Json.objects(vf)) {
            val st = parse(v.optString("st"), owner) ?: continue
            if (st.optString("t") != type || hash(type, v.optString("s"), key) != st.optString("h")) continue
            val id = v.optString("st") + "\n" + v.optString("sg")
            val ok = checked[id] ?: run {
                val bundle = try {
                    attestationKey(fetch)
                } catch (_: Exception) {
                    return out // the key could not be had (offline): nothing is marked, and nothing remembered
                }
                val r = try {
                    bundle.verify(CONTEXT, ByteArray(32), v.optString("st").toByteArray(Charsets.UTF_8), Base64.getDecoder().decode(v.optString("sg")))
                } catch (_: Exception) {
                    false
                }
                checked[id] = r
                r
            }
            if (ok) out.add(Mark(type, st.optString("m"), st.optInt("l"), st.optString("at")))
        }
        return out
    }
}
