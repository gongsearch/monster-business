package monster.mycontact.android.e2e

import monster.mycontact.crypto.AccountKeys
import monster.mycontact.crypto.Identity
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.text.Normalizer
import java.time.Instant
import java.util.Base64
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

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
    val TYPES = listOf("mail", "name", "birthday", "address", "company", "maildomain")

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

    private val MAIL_DOMAIN = Regex("^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.){1,8}[a-z]{2,63}$")

    /**
     * maildomain: the domain of an address that is one (Contact.MAIL: exactly one "@", nothing else around it;
     * security review K4), or of "@domain" (an entry's individual addresses), lower case; null for anything else.
     */
    fun domainKey(a: String?): String? {
        val s = (a ?: "").trim()
        if (s.startsWith("@")) return s.substring(1).lowercase(Locale.ROOT).takeIf { MAIL_DOMAIN.matches(it) }
        return if (Contact.MAIL.matches(s)) s.substring(s.indexOf('@') + 1).lowercase(Locale.ROOT) else null
    }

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
        // the own profile's entry names its alias domain (al.d, its own a stays the real address); a received one
        // carries the alias itself
        "maildomain" -> Alias.domainOf(value) ?: str(value, "a")?.let { domainKey(it) }
        else -> null
    }

    /**
     * The statement of an attestation if it fits a value of this type of the account [owner] (without checking the
     * signature): parsed, about owner, hash over the value's match key and salt; a maildomain one only while younger
     * than 366 days. A mail value is also covered by a maildomain attestation (an individual address, §3).
     */
    fun fits(type: String, value: JSONObject?, v: JSONObject, owner: String?, now: java.time.Instant = java.time.Instant.now()): JSONObject? {
        val st = parse(v.optString("st"), owner) ?: return null
        val t = st.optString("t")
        if (t != type && !(type == "mail" && t == "maildomain")) return null
        val key = keyOf(t, value) ?: return null
        if (hash(t, v.optString("s"), key) != st.optString("h")) return null
        if (t == "maildomain") {
            val at = try {
                java.time.Instant.parse(st.optString("at"))
            } catch (_: Exception) {
                return null
            }
            if (!at.plus(java.time.Duration.ofDays(Alias.VALID_DAYS)).isAfter(now) || at.isAfter(now.plus(java.time.Duration.ofDays(1)))) return null
        }
        return st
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
        "maildomain" -> Json.objects(profile.optJSONArray("m"))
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
                "maildomain" -> Alias.cleanDomain(a.optString("value")) ?: continue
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

    /** A checked statement: type, method ("mail", "de-eid", "vies", "account": the login address at sign-up, K2), level, when; domain: the domain a maildomain statement was checked for (K4). */
    class Mark(val type: String, val method: String, val level: Int, val at: String, val domain: String? = null)

    @Volatile private var key: Identity.PublicBundle? = null
    /** Checked signatures by SHA-256 of statement and signature: bounded, the least recently used go (M9). */
    private val checked = object : LinkedHashMap<String, Boolean>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Boolean>?): Boolean = size > 2000
    }

    /**
     * The server's attestation key from GET /api/verify/key ({bundle, fp}); cached. Its fingerprint must be one of the
     * pinned ones (Pins.attestationFps, security review B19), not only the one in the same answer. It also signs the
     * company statements (Business.checkStatement).
     */
    fun attestationKey(fetch: (String) -> ByteArray): Identity.PublicBundle {
        key?.let { return it }
        val r = Json.parse(fetch("/api/verify/key"))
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
        val out = mutableListOf<Mark>()
        for (v in Json.objects(vf)) {
            val st = fits(type, value, v, owner) ?: continue
            if (v.optString("st").length > 1000 || v.optString("sg").length > 6000) continue // longer than any real one
            val id = B64.enc(java.security.MessageDigest.getInstance("SHA-256").digest((v.optString("st") + "\n" + v.optString("sg")).toByteArray(Charsets.UTF_8)))
            val ok = synchronized(checked) { checked[id] } ?: run {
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
                synchronized(checked) { checked[id] = r }
                r
            }
            if (ok) out.add(Mark(st.optString("t"), st.optString("m"), st.optInt("l"), st.optString("at"), if (st.optString("t") == "maildomain") keyOf("maildomain", value) else null))
        }
        return out
    }
}

// Alias sits in this file because the company library (monster-business) builds from a fixed list of the app's files
// (Verify.kt among them): Contact, Sharing and Verify use it.

/**
 * Individual mail addresses per recipient (API repo docs/alias-mail-draft.md, formats in §3): a user who proved a
 * catch-all domain (attestation `maildomain`) gives every recipient its own address there, derived from the account
 * key, so every device of the account computes the same and the server none. Pure functions here (checked with
 * dev/alias-vectors.json); the routes and re-boxing are in AliasRoutes.
 *
 * - profile mail entry: {id, t, a, g, vf, al?: {d}} (a stays the real address)
 * - list entry of a recipient (out): alg (generation), alp (prefix), alr ([{a, until}] retired), alx (real address),
 *   pah (hash of the pa its mailbox key holds; a change is boxed again); list.ald: removed connections' addresses
 * - group view: an aliased entry as {id, t, l?, al: 1}; the address travels in the mailbox key's pa = {"<id>": {a, vf}}
 * - public page: the page's alias directly in its view (r = "page:<id>", prefix ""); its group record keeps alg, alp,
 *   and alh = [{id, alg, until}] for pages taken off (the same names as the web's aliases.js)
 */
object Alias {
    /** A maildomain attestation holds this long after its "at" (renewed yearly). */
    const val VALID_DAYS = 366L

    /** After this many days the app asks to renew (about 11 months). */
    const val RENEW_DAYS = 335L

    private const val ABC = "abcdefghijklmnopqrstuvwxyz234567"
    private const val LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    private val DOMAIN = Regex("^(?=.{4,253}$)(?:$LABEL\\.)+(?=[a-z0-9-]*[a-z])$LABEL$")
    private val MARKS = Regex("\\p{M}+")
    private val OTHER = Regex("[^a-z0-9]+")
    private val ADDRESS = Regex("^[^@\\s]{1,64}@[a-z0-9.-]{4,253}$", RegexOption.IGNORE_CASE)
    private val TAG = Regex("^[a-z2-7]{8}$")

    // ------------------------------------------------------------------ derivation (§3)

    /** K_alias = HMAC-SHA256(AK, "monster-account:alias"). */
    fun key(accountKey: ByteArray): ByteArray = AccountKeys.derive(accountKey, "alias")

    /** RFC 4648 base32, lower case, no padding. */
    fun base32(bytes: ByteArray): String {
        val out = StringBuilder()
        var buffer = 0
        var bits = 0
        for (b in bytes) {
            buffer = (buffer shl 8) or (b.toInt() and 0xff)
            bits += 8
            while (bits >= 5) {
                out.append(ABC[(buffer shr (bits - 5)) and 31])
                bits -= 5
            }
        }
        if (bits > 0) out.append(ABC[(buffer shl (5 - bits)) and 31])
        return out.toString()
    }

    /** The 8 characters that make a recipient's address: base32(HMAC(K_alias, "monster-alias-v1\n" + r + "\n" + gen)). */
    fun tag(k: ByteArray, r: String, gen: Int): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(k, "HmacSHA256"))
        return base32(mac.doFinal("monster-alias-v1\n$r\n$gen".toByteArray(Charsets.UTF_8))).substring(0, 8)
    }

    /** slug(name): ß→ss, NFKD, combining marks dropped, lower case, other runs → "-", trimmed, 20 characters, trimmed. */
    fun slug(name: String?): String {
        var s = (name ?: "").replace("ß", "ss")
        s = MARKS.replace(Normalizer.normalize(s, Normalizer.Form.NFKD), "").lowercase(Locale.ROOT)
        s = OTHER.replace(s, "-").trim('-')
        return s.take(20).trim('-')
    }

    fun address(k: ByteArray, r: String, gen: Int, prefix: String?, domain: String): String =
        (if (prefix.isNullOrEmpty()) "" else "$prefix.") + tag(k, r, gen) + "@" + domain

    /** An ASCII domain in lower case (an internationalised one in its xn-- form), or null. */
    fun cleanDomain(raw: Any?): String? {
        val d = (raw as? String)?.trim()?.lowercase(Locale.ROOT)?.removeSuffix(".") ?: return null
        return d.takeIf { DOMAIN.matches(it) }
    }

    // ------------------------------------------------------------------ the profile

    /** The alias domain of a mail entry (al: {d}), or null. */
    fun domainOf(entry: JSONObject?): String? = (entry?.opt("al") as? JSONObject)?.let { cleanDomain(it.opt("d")) }

    /** The mail entries that give recipients their own address. */
    fun aliased(profile: JSONObject): List<JSONObject> = Json.objects(profile.optJSONArray("m")).filter {
        domainOf(it) != null && !Json.blank(it.opt("a")) && Json.str(it, "id") != null
    }

    /** The statement type of an attestation, or null. */
    fun typeOf(v: JSONObject): String? = try {
        JSONObject(v.optString("st")).opt("t") as? String
    } catch (_: Exception) {
        null
    }

    /** The attestations of one type on an entry (null if none). */
    fun attestations(entry: JSONObject, type: String): JSONArray? =
        Json.objects(entry.optJSONArray("vf")).filter { typeOf(it) == type }.takeIf { it.isNotEmpty() }?.let { Json.array(it) }

    /** The time of an attestation's statement, or null. */
    fun attestedAt(v: JSONObject): Instant? = try {
        Instant.parse(JSONObject(v.optString("st")).optString("at"))
    } catch (_: Exception) {
        null
    }

    /** The newest maildomain statement time on an entry, or null. */
    fun provedAt(entry: JSONObject): Instant? = Json.objects(entry.optJSONArray("vf")).filter { typeOf(it) == "maildomain" }.mapNotNull { attestedAt(it) }.maxOrNull()

    // ------------------------------------------------------------------ names and prefixes

    /** A name as the owner has it: company, else prefix, given, middle, family name, suffix. */
    fun nameText(n: Any?): String = when (n) {
        is String -> n.trim()
        is JSONObject -> {
            val c = Json.str(n, "c")?.trim().orEmpty()
            if (c.isNotEmpty()) c
            else listOf("p", "g", "m", "f", "s").mapNotNull { Json.str(n, it)?.trim() }.filter { it.isNotEmpty() }.joinToString(" ")
        }
        else -> ""
    }

    /**
     * The prefix of a recipient's addresses, computed once from its list entry: a company's checked register name, else
     * its domain's first label (the connection's name is "domain · register name", from its checked statement); a
     * person's name.
     */
    fun prefixOf(entry: JSONObject): String {
        val name = nameText(entry.opt("n"))
        if (entry.optString("t") != "business") return slug(name)
        val register = name.substringAfter(" · ", "")
        return slug(register.ifEmpty { name.substringBefore(" · ").substringBefore('.') })
    }

    // ------------------------------------------------------------------ what a recipient gets

    /**
     * Hash of a pa (null: no pa), kept on the recipient's list entry as pah so a change is boxed again once:
     * base64url of the first 16 bytes of SHA-256(canonical JSON), as the web's aliases.hashOf.
     */
    fun hash(pa: JSONObject?): String? =
        pa?.let { B64.url(MessageDigest.getInstance("SHA-256").digest(Json.canonical(it).toByteArray(Charsets.UTF_8)).copyOf(16)) }

    /**
     * The aliases of one account, for the mailbox keys it writes: K_alias and the aliased entries of its profile. pa()
     * remembers what it gave for which mailbox; store() notes that on the list entries (pah).
     */
    class Plan(val k: ByteArray, val profile: JSONObject) {
        val entries: List<JSONObject> = aliased(profile)
        private val boxed = LinkedHashMap<String, String?>()

        fun visible(groupId: String) = entries.filter { Json.strings(it.optJSONArray("g")).contains(groupId) }

        /**
         * The recipient's addresses: {"<entry id>": {a, vf}} for the aliased entries its group sees; null if none or if
         * it has no prefix yet (reboxAliases writes alp and alg first, so every device gives the same address).
         */
        fun pa(entry: JSONObject, groupId: String, mailbox: String? = null): JSONObject? {
            val pa = if (!entry.has("alp")) null else JSONObject().also { out ->
                for (e in visible(groupId)) {
                    val item = JSONObject()
                    if (entry.optBoolean("alx")) {
                        // an exception the user made: the real address and its own mail attestation
                        item.put("a", e.getString("a"))
                        attestations(e, "mail")?.let { item.put("vf", it) }
                    } else {
                        item.put("a", address(k, Json.str(entry, "r").orEmpty(), entry.optInt("alg", 0), entry.optString("alp"), domainOf(e)!!))
                        attestations(e, "maildomain")?.let { item.put("vf", it) }
                    }
                    out.put(e.getString("id"), item)
                }
            }?.takeIf { it.length() > 0 }
            if (mailbox != null) synchronized(boxed) { boxed[mailbox] = hash(pa) }
            return pa
        }

        /** The current addresses of a recipient (entry id → address); none while it sees the real one or has no prefix. */
        fun addresses(entry: JSONObject, groupId: String): Map<String, String> {
            if (!entry.has("alp") || entry.optBoolean("alx")) return emptyMap()
            return visible(groupId).associate {
                it.getString("id") to address(k, Json.str(entry, "r").orEmpty(), entry.optInt("alg", 0), entry.optString("alp"), domainOf(it)!!)
            }
        }

        /** Notes on the list what was boxed (pah; inside Lists.update, kept for a write that lost and runs again). */
        fun store(list: JSONObject) {
            val done = synchronized(boxed) { boxed.toMap() }
            for ((m, h) in done) {
                val e = Lists.find(list, "out", "m", m) ?: continue
                if (h == null) e.remove("pah") else e.put("pah", h)
            }
        }

        /**
         * Recipients whose group sees an aliased entry get their prefix and generation once (inside Lists.update; the
         * first writer wins). Connected again after a removal: the prefix of then, the next generation (list.ald).
         */
        fun assignPrefixes(list: JSONObject, prefixes: Map<String, String>) {
            for (e in Lists.arr(list, "out")) {
                val r = Json.str(e, "r") ?: continue
                if (e.has("alp") || r !in prefixes) continue
                val before = Json.objects(list.optJSONArray("ald")).filter { it.optString("r") == r }
                if (before.isNotEmpty()) {
                    e.put("alp", before.last().optString("alp"))
                    e.put("alg", before.maxOf { it.optInt("alg", 0) } + 1)
                } else e.put("alp", prefixes.getValue(r)).put("alg", 0)
            }
        }

        /** A public page's addresses for its view: entry id → {a, vf} (r = "page:" + its id, no prefix). */
        fun page(record: JSONObject): Map<String, JSONObject> {
            val pub = Json.str(record, "pub") ?: return emptyMap()
            return visible(record.getString("u")).associate { e ->
                val item = JSONObject().put("a", address(k, "page:$pub", record.optInt("alg", 0), record.optString("alp", ""), domainOf(e)!!))
                attestations(e, "maildomain")?.let { item.put("vf", it) }
                e.getString("id") to item
            }
        }
    }

    /** The plan of the account a call works on (its profile loaded unless given). */
    fun plan(c: Ctx, profile: JSONObject? = null): Plan = Plan(key(c.keys.accountKey), profile ?: Store.loadProfile(c).profile)

    /** The view entry of an aliased mail entry: {id, t, l?, al: 1}. */
    fun placeholder(e: JSONObject): JSONObject {
        val out = JSONObject().put("al", 1)
        e.opt("id")?.let { out.put("id", it) }
        e.opt("t")?.let { out.put("t", it) }
        e.opt("l")?.takeIf { it != JSONObject.NULL }?.let { out.put("l", it) }
        return out
    }

    // ------------------------------------------------------------------ the recipient's side

    /**
     * Fills the addresses of a received view from the pa of my own mailbox key (owner-signed; others carry none): an
     * aliased entry {id, t, al: 1} gets a and vf; without an address for me it is left out.
     */
    fun merge(contact: JSONObject?, pa: JSONObject?): JSONObject? {
        val m = contact?.optJSONArray("m") ?: return contact
        val out = JSONArray()
        for (e in Json.objects(m)) {
            if (!e.has("al")) {
                out.put(e)
                continue
            }
            val given = pa?.optJSONObject(e.optString("id"))
            val a = (given?.opt("a") as? String)?.trim()
            if (a == null || !ADDRESS.matches(a)) continue
            e.remove("al")
            e.remove("vf")
            e.put("a", a)
            Verify.cleanVf(given.opt("vf"))?.let { e.put("vf", it) }
            out.put(e)
        }
        if (out.length() > 0) contact.put("m", out) else contact.remove("m")
        return contact
    }

    /** The version the address book keeps for a received contact: the view's, changed when my pa changes. */
    fun version(viewVersion: Long, pa: JSONObject?): Long {
        val h = hash(pa) ?: return viewVersion
        val low = B64.fromUrl(h).let { b -> ((b[0].toLong() and 0x7f) shl 24) or ((b[1].toLong() and 0xff) shl 16) or ((b[2].toLong() and 0xff) shl 8) or (b[3].toLong() and 0xff) }
        return ((viewVersion and 0xffffffffL) shl 31) or low or 1L
    }

    // ------------------------------------------------------------------ retired addresses

    /**
     * A connection ends (removed, left, account deleted): its addresses stay known in list.ald ({r, n, t, alp, alg, alr,
     * alx?, given?, c, until}), for the lookup, the filter rules and a later reconnection (as the web's list.js).
     */
    fun retire(list: JSONObject, entry: JSONObject?) {
        if (entry == null || !entry.has("alp")) return
        val kept = JSONObject().put("r", s(entry.opt("r"))).put("n", entry.opt("n") ?: JSONObject.NULL).put("t", entry.optString("t").ifEmpty { "person" })
            .put("alp", entry.optString("alp")).put("alg", entry.optInt("alg", 0)).put("alr", entry.optJSONArray("alr") ?: JSONArray())
            .put("c", entry.opt("c") ?: JSONObject.NULL).put("until", Instant.now().toString())
        if (entry.optBoolean("alx")) kept.put("alx", true)
        if (entry.has("pah") && !entry.optBoolean("alx")) kept.put("given", true) // its current address was in its mailbox key
        val all = Json.objects(list.optJSONArray("ald")) + kept
        list.put("ald", Json.array(all.takeLast(1000)))
    }

    // ------------------------------------------------------------------ lookup and export

    /** One address given out: to whom (name, recipient), since or until when, active or retired. */
    class Given(val address: String, val name: Any?, val recipient: String?, val kind: String, val active: Boolean, val since: String?, val until: String?) {
        fun json(): JSONObject = JSONObject().put("address", address).put("name", name ?: JSONObject.NULL).put("recipient", recipient ?: JSONObject.NULL)
            .put("kind", kind).put("active", active).put("since", since ?: JSONObject.NULL).put("until", until ?: JSONObject.NULL)
    }

    private fun s(v: Any?): String = if (v == null || v == JSONObject.NULL) "" else v.toString()

    /** Who got or gets addresses: recipients (out), removed connections (ald), pages now and before (group alh). */
    private class Holder(val kind: String, val r: String, val name: Any?, val alp: String, val alg: Int, val since: String?, val until: String?,
                         val alr: List<JSONObject>, val real: Boolean, val given: Boolean, val active: Boolean)

    private fun holders(list: JSONObject, groups: List<JSONObject>): List<Holder> {
        val out = ArrayList<Holder>()
        for (e in Lists.arr(list, "out")) {
            if (!e.has("alp")) continue
            out.add(Holder(if (e.optString("t") == "business") "business" else "person", s(e.opt("r")), e.opt("n"), e.optString("alp"), e.optInt("alg", 0),
                Json.str(e, "c"), null, Json.objects(e.optJSONArray("alr")), e.optBoolean("alx"), true, true))
        }
        for (e in Json.objects(list.optJSONArray("ald"))) {
            out.add(Holder("removed", s(e.opt("r")), e.opt("n"), e.optString("alp"), e.optInt("alg", 0), Json.str(e, "c"), Json.str(e, "until"),
                Json.objects(e.optJSONArray("alr")), e.optBoolean("alx"), e.optBoolean("given"), false))
        }
        for (g in groups) {
            val pub = Json.str(g, "pub")
            if (pub != null && g.has("alg")) out.add(Holder("page", "page:$pub", g.opt("n"), g.optString("alp", ""), g.optInt("alg", 0), null, null, emptyList(), false, true, true))
            for (h in Json.objects(g.optJSONArray("alh"))) {
                out.add(Holder("page", "page:" + s(h.opt("id")), g.opt("n"), "", h.optInt("alg", 0), null, Json.str(h, "until"), emptyList(), false, true, false))
            }
        }
        return out
    }

    /** The domains set up now and those of addresses given before. */
    private fun domains(plan: Plan, all: List<Holder>): List<String> {
        val set = LinkedHashSet(plan.entries.mapNotNull { domainOf(it) })
        for (h in all) for (x in h.alr) cleanDomain(s(x.opt("a")).substringAfterLast('@'))?.let { set.add(it) }
        return set.toList()
    }

    /**
     * Every address given out: the current ones of each recipient and public page (at every domain in use), those
     * retired (alr), and the last ones of removed connections and pages taken off (as the web's aliases.addresses).
     */
    fun given(plan: Plan, list: JSONObject, groups: List<JSONObject>): List<Given> {
        val all = holders(list, groups)
        val ds = domains(plan, all)
        val out = LinkedHashMap<String, Given>()
        fun add(g: Given) { if (g.address !in out) out[g.address] = g }
        for (h in all) if (h.active && !h.real) for (d in ds) add(Given(address(plan.k, h.r, h.alg, h.alp, d), h.name, h.r, h.kind, true, h.since, null))
        for (h in all) {
            for (x in h.alr) add(Given(s(x.opt("a")).lowercase(Locale.ROOT), h.name, h.r, h.kind, false, null, Json.str(x, "until")))
            if (!h.active && (h.given || h.kind == "page")) for (d in ds) add(Given(address(plan.k, h.r, h.alg, h.alp, d), h.name, h.r, h.kind, false, null, h.until))
        }
        return out.values.filter { it.address.isNotEmpty() }
    }

    /** The tag of an address (the 8 characters before "@", after the prefix), or null. */
    fun tagOf(address: String): String? {
        val local = address.trim().lowercase(Locale.ROOT).substringBeforeLast('@', "")
        return local.substringAfterLast('.').takeIf { TAG.matches(it) }
    }

    /**
     * Who got an address: recomputed for every recipient, removed connection and page (all generations up to the
     * last one). Matched by the tag, so a changed prefix or domain still finds it.
     */
    fun whoHas(plan: Plan, list: JSONObject, groups: List<JSONObject>, address: String): List<Given> {
        val tag = tagOf(address) ?: return emptyList()
        val found = ArrayList<Given>()
        for (h in holders(list, groups)) {
            for (gen in h.alg downTo 0) {
                if (tag(plan.k, h.r, gen) != tag) continue
                val current = gen == h.alg && h.active && !h.real
                val retired = h.alr.firstOrNull { tagOf(s(it.opt("a"))) == tag }
                found.add(Given(address.trim(), h.name, h.r, h.kind, current, h.since, if (current) null else Json.str(retired, "until") ?: h.until))
                break
            }
        }
        return found
    }

    private fun sieveString(text: String) = "\"" + text.replace("\\", "\\\\").replace("\"", "\\\"").replace(Regex("[\\r\\n]+"), " ") + "\""

    private fun folderName(name: String) = name.replace(Regex("[/\\\\.\\r\\n\"*%]+"), " ").trim().ifEmpty { "?" }

    /**
     * A Sieve script (RFC 5228, 5429) for the user's mail server: retired addresses are refused; with folders, mail to
     * each active address goes to a folder named after its recipient. names: address → the recipient's name to show.
     */
    fun sieve(given: List<Given>, folders: Boolean, names: (Given) -> String, reason: String, generated: String): String {
        val retired = given.filter { !it.active }.map { it.address.lowercase(Locale.ROOT) }.distinct().sorted()
        val active = given.filter { it.active }.sortedBy { it.address }
        val b = StringBuilder()
        val require = mutableListOf("\"envelope\"")
        if (retired.isNotEmpty()) require.add("\"reject\"")
        if (folders && active.isNotEmpty()) require.addAll(listOf("\"fileinto\"", "\"mailbox\""))
        b.append("# mycontact.monster: individual addresses, ").append(generated).append("\n")
        b.append("require [").append(require.joinToString(", ")).append("];\n\n")
        if (retired.isNotEmpty()) {
            b.append("# retired addresses\n")
            b.append("if envelope :is \"to\" [\n")
            b.append(retired.joinToString(",\n") { "    " + sieveString(it) }).append("\n] {\n")
            b.append("    reject ").append(sieveString(reason)).append(";\n    stop;\n}\n\n")
        }
        if (folders && active.isNotEmpty()) {
            b.append("# one folder per recipient\n")
            for (g in active) {
                b.append("if envelope :is \"to\" ").append(sieveString(g.address.lowercase(Locale.ROOT))).append(" {\n")
                b.append("    fileinto :create ").append(sieveString(folderName(names(g)))).append(";\n}\n")
            }
        }
        return b.toString()
    }

    /** The addresses as a plain list: address, state, recipient, since or until (tab separated). */
    fun plainList(given: List<Given>, names: (Given) -> String): String =
        given.sortedWith(compareBy<Given>({ !it.active }, { it.address })).joinToString("\n", postfix = "\n") { g ->
            listOf(g.address, if (g.active) "active" else "retired", names(g), (if (g.active) g.since else g.until).orEmpty()).joinToString("\t")
        }
}
