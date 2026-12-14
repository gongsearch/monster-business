package monster.mycontact.android.e2e

import com.google.i18n.phonenumbers.PhoneNumberUtil
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import java.util.Calendar
import java.util.TimeZone

/**
 * The rules of a profile (docs/e2e-spec.md §7.1), as the web's src/e2e/contact.js (itself a port of the server's
 * MyContact, Name, the entry classes and ViewRenderer): the client cleans, checks and normalises the profile and
 * renders the views the groups see. Same JSON as the web: short keys, empty values left out, phone numbers in
 * international format.
 */
object Contact {
    const val PRIVATE = "private"
    const val BUSINESS = "business"
    const val VIEW_FORMAT = 1
    private val SITE_TYPES = setOf("Headquarters", "Branch")
    private val ROLES = setOf("General", "Sales", "Support", "Billing", "Purchasing", "Press", "Management", "HR", "Technical", "Custom")
    private val EVENT_TYPES = setOf("Birthday", "Anniversary", "Custom")
    /** The types of the lists added 2026-12-14 (docs/profile-fields-draft.md §1). */
    val SOCIAL_TYPES = listOf("Mastodon", "Bluesky", "LinkedIn", "Xing", "Instagram", "Facebook", "X", "TikTok", "YouTube", "GitHub", "Custom")
    val MESSENGER_TYPES = listOf("Signal", "WhatsApp", "Telegram", "Threema", "Matrix", "XMPP", "Custom")
    val BANK_TYPES = listOf("Home", "Work", "Custom")
    val PAYMENT_TYPES = listOf("PayPal", "Lightning", "Custom")
    val DATE_TYPES = listOf("Birthday", "Anniversary", "Custom")
    private val IBAN = Regex("^[A-Z]{2}[0-9]{2}[A-Z0-9]+$")
    private val BIC = Regex("^[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$")
    private val PAYPAL_NAME = Regex("^[A-Za-z0-9._-]{1,64}$")
    private val PAYPAL_LINK = Regex("^(?:https://)?(?:www\\.)?paypal\\.me/([^/?#\\s]*)$", RegexOption.IGNORE_CASE)
    private val ID = Regex("^[A-Za-z0-9_-]{1,22}$")
    private val UUID_RE = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", RegexOption.IGNORE_CASE)
    private val TIME = Regex("^([01][0-9]|2[0-3]):[0-5][0-9]$|^24:00$")
    private val DATE = Regex("^(\\d{4}|-)-(\\d{2})-(\\d{2})$")
    val MAIL = Regex("^(?=[a-zA-Z0-9@._%+-]{6,254}$)[a-zA-Z0-9._%+-]{1,64}@(?:[a-zA-Z0-9-]{1,63}\\.){1,8}[a-zA-Z]{2,63}$")
    /** A web address: optional http(s)://, host name labels of letters, digits and hyphens (not at either end; punycode ok), port, path (as the web's contact.js). */
    val URL = Regex("^(?:https?://)?(?:[a-z0-9._%+~-]+(?::[a-z0-9._%+~-]*)?@)?(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})(?::\\d{1,5})?(?:[/?#][-a-z0-9@:%_+.~#?&/=]*)?$", RegexOption.IGNORE_CASE)

    /** Entry lists: key → the text fields of their entries (besides l, t, id, g). */
    val LISTS: Map<String, List<String>> = linkedMapOf(
        "a" to listOf("s", "c", "co", "po", "pc", "r", "ge"),
        "o" to listOf("c", "d", "j", "o", "ti"),
        "p" to listOf("n"),
        "m" to listOf("a"),
        "w" to listOf("u"),
        "e" to listOf("d"),
        "cp" to listOf("nm", "p", "m"),
        "sm" to listOf("u"),
        "im" to listOf("h"),
        "ba" to listOf("ib", "bi", "ho", "bn"),
        "pa" to listOf("v"),
    )
    private val NAME_FIELDS = listOf("f", "g", "m", "p", "s", "c", "lf", "nn", "pg", "pf")
    /** Name fields of a private person only: nickname and phonetic name. */
    private val PERSON_EXTRA = listOf("nn", "pg", "pf")

    /** The name types a data request can ask for (a request group's record field bn lists the chosen ones, B4). */
    val NAME_TYPES = listOf("name", "company")

    /** The parts of the name object a name type stands for. */
    fun nameParts(type: String): List<String> = when (type) {
        "name" -> listOf("p", "g", "m", "f", "s")
        "company" -> listOf("c", "lf")
        else -> emptyList()
    }
    private val PERSON = listOf("p", "g", "m", "f", "s")
    private val ENTITIES = mapOf("amp" to "&", "lt" to "<", "gt" to ">", "quot" to "\"", "apos" to "'", "nbsp" to " ")
    private val phones by lazy { PhoneNumberUtil.getInstance() }
    private val random = SecureRandom()

    private fun blank(v: Any?) = Json.blank(v)

    // JavaScript's \s: Unicode white space too
    private const val JS_SPACE = "\\s\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff"
    private val JS_SPACES = Regex("[$JS_SPACE]+")
    private val IBAN_NOISE = Regex("[$JS_SPACE-]")
    private val BIC_NOISE = Regex("[$JS_SPACE]")

    /** Text without markup, whitespace collapsed (as Jsoup's text() on the server). */
    fun cleanText(value: Any?): String? {
        if (value == null || value == JSONObject.NULL) return null
        var s = value.toString().replace(Regex("<[^>]*>"), " ")
        s = Regex("&(#x?[0-9a-f]+|[a-z]+);", RegexOption.IGNORE_CASE).replace(s) { m ->
            val e = m.groupValues[1]
            if (e[0] == '#') {
                val code = if (e.length > 1 && e[1].lowercaseChar() == 'x') e.substring(2).toInt(16) else e.substring(1).toInt()
                String(Character.toChars(code))
            } else ENTITIES[e.lowercase()] ?: m.value
        }
        return s.replace(JS_SPACES, " ").trim()
    }

    /** An international phone number; throws IllegalArgumentException if it is not one. */
    fun formatPhone(number: String?): String {
        val parsed = try {
            phones.parse(cleanText(number) ?: "", "ZZ")
        } catch (e: Exception) {
            throw IllegalArgumentException("invalid phone number")
        }
        if (!phones.isValidNumber(parsed)) throw IllegalArgumentException("invalid phone number")
        return phones.format(parsed, PhoneNumberUtil.PhoneNumberFormat.INTERNATIONAL)
    }

    private fun validPhone(number: String?) = try {
        formatPhone(number)
        true
    } catch (e: IllegalArgumentException) {
        false
    }

    private fun put(target: JSONObject, key: String, value: Any?) {
        if (value == null || value == "" || (value is JSONArray && value.length() == 0)) return
        target.put(key, value)
    }

    private fun cleanHours(h: Any?): JSONObject? {
        if (h !is JSONObject) return null
        val out = JSONObject()
        val days = h.optJSONArray("d")
        out.put("d", JSONArray().also { d ->
            if (days != null) for (i in 0 until days.length()) {
                val day = days.opt(i) as? JSONArray
                d.put(JSONArray().also { list ->
                    if (day != null) for (j in 0 until day.length()) {
                        val interval = day.optJSONObject(j)
                        list.put(JSONObject().also { iv ->
                            put(iv, "f", interval?.opt("f")?.takeIf { it != JSONObject.NULL }?.toString())
                            put(iv, "t", interval?.opt("t")?.takeIf { it != JSONObject.NULL }?.toString())
                        })
                    }
                })
            }
        })
        put(out, "x", cleanText(h.opt("x")))
        return out
    }

    private fun cleanEntry(list: String, raw: JSONObject?): JSONObject {
        val e = JSONObject()
        put(e, "l", cleanText(raw?.opt("l")))
        put(e, "t", raw?.opt("t")?.takeIf { it != JSONObject.NULL }?.toString())
        val id = raw?.opt("id")
        if (id is String && ID.matches(id)) e.put("id", id)
        val groups = raw?.opt("g") as? JSONArray
        put(e, "g", if (groups != null) Json.array(Json.strings(groups).filter { UUID_RE.matches(it) }.map { it.lowercase() }.distinct()) else JSONArray())
        for (f in LISTS.getValue(list)) {
            val v = raw?.opt(f) ?: continue
            if (v == JSONObject.NULL) continue
            put(e, f, if (list == "e") v.toString().trim() else cleanText(v))
        }
        if (list == "a" && raw?.opt("h") != null && raw.opt("h") != JSONObject.NULL) e.put("h", cleanHours(raw.opt("h")))
        // attestations (§7.13); dates keep them on the birthday only
        if (list == "m" || list == "a" || (list == "e" && e.opt("t") == "Birthday")) Verify.cleanVf(raw?.opt("vf"))?.let { e.put("vf", it) }
        // individual addresses at a proved catch-all domain (docs/alias-mail-draft.md §2)
        if (list == "m") Alias.domainOf(raw)?.let { e.put("al", JSONObject().put("d", it)) }
        return e
    }

    /** A profile from untrusted JSON: known fields only, text without markup, ids and group ids checked. */
    fun cleanProfile(raw: JSONObject?): JSONObject {
        val p = JSONObject()
        val n = JSONObject()
        for (f in NAME_FIELDS) put(n, f, cleanText(raw?.optJSONObject("n")?.opt(f)))
        Verify.cleanVf(raw?.optJSONObject("n")?.opt("vf"))?.let { n.put("vf", it) }
        p.put("n", n)
        for (list in LISTS.keys) p.put(list, JSONArray().also { a -> Json.objects(raw?.optJSONArray(list)).forEach { a.put(cleanEntry(list, it)) } })
        if (raw?.opt("k") == BUSINESS) p.put("k", BUSINESS)
        return p
    }

    fun validDate(date: String?): Boolean {
        val m = DATE.find(date ?: "") ?: return false
        val month = m.groupValues[2].toInt()
        val day = m.groupValues[3].toInt()
        val noYear = m.groupValues[1] == "-"
        val year = if (noYear) 2000 else m.groupValues[1].toInt() // a leap year when there is no year
        val c = Calendar.getInstance(TimeZone.getTimeZone("UTC")).apply {
            isLenient = true
            clear()
            set(year, month - 1, day)
        }
        if (c.get(Calendar.MONTH) != month - 1 || c.get(Calendar.DAY_OF_MONTH) != day) return false
        if (noYear) return true
        return year >= 1900 && c.timeInMillis <= System.currentTimeMillis()
    }

    private fun validHours(h: JSONObject): Boolean {
        val d = h.optJSONArray("d") ?: return false
        if (d.length() > 7) return false
        for (i in 0 until d.length()) {
            val day = d.optJSONArray(i) ?: return false
            if (day.length() > 4) return false
            for (j in 0 until day.length()) {
                val iv = day.optJSONObject(j) ?: return false
                val f = Json.str(iv, "f") ?: ""
                val t = Json.str(iv, "t") ?: ""
                if (!TIME.matches(f) || !TIME.matches(t) || f >= t) return false
            }
        }
        val x = Json.str(h, "x")
        return x == null || x.length <= 300
    }

    private fun filter(p: JSONObject, list: String, keep: (JSONObject) -> Boolean) {
        p.put(list, Json.array(Json.objects(p.optJSONArray(list)).filter(keep)))
    }

    /** The server's checks (MyContact.validate); drops empty web sites, dates and contact persons. False: refuse. */
    fun validate(p: JSONObject): Boolean {
        filter(p, "w") { !blank(it.opt("u")) }
        for (w in Json.objects(p.optJSONArray("w"))) {
            val u = w.getString("u").trim()
            if (!URL.matches(u) || u.length > 64) return false
            if (w.opt("t") == null || (w.opt("t") == "Custom" && blank(w.opt("l")))) return false
        }
        for (a in Json.objects(p.optJSONArray("a"))) a.optJSONObject("h")?.let { if (!validHours(it)) return false }
        for (a in Json.objects(p.optJSONArray("a"))) if (a.has("ge") && !Geo.valid(a.optString("ge"))) return false
        filter(p, "e") { !blank(it.opt("d")) }
        val events = Json.objects(p.optJSONArray("e"))
        if (events.size > 10 || events.count { it.opt("t") == "Birthday" } > 1) return false
        for (e in events) if (e.opt("t") !in EVENT_TYPES || !validDate(Json.str(e, "d")) || !labelOk(e)) return false
        if (!validNewLists(p)) return false
        filter(p, "cp") { !(blank(it.opt("nm")) && blank(it.opt("p")) && blank(it.opt("m"))) }
        for (c in Json.objects(p.optJSONArray("cp"))) {
            if (c.opt("t") !in ROLES) return false
            if (c.opt("t") == "Custom" && blank(c.opt("l"))) return false
            if (!blank(c.opt("m")) && !MAIL.matches(c.getString("m").trim())) return false
            if (!blank(c.opt("p")) && !validPhone(Json.str(c, "p"))) return false
        }
        for (ph in Json.objects(p.optJSONArray("p"))) if (!validPhone(Json.str(ph, "n"))) return false
        for (ph in Json.objects(p.optJSONArray("p"))) ph.put("n", formatPhone(Json.str(ph, "n")))
        return true
    }

    /** A label: at most 64 characters, required for Custom. */
    private fun labelOk(e: JSONObject): Boolean {
        val l = Json.str(e, "l")
        if (l != null && l.length > 64) return false
        return e.opt("t") != "Custom" || !blank(l)
    }

    private fun typed(e: JSONObject, types: List<String>) = e.opt("t") in types && labelOk(e)

    private fun tooLong(e: JSONObject, key: String, max: Int) = (Json.str(e, key)?.length ?: 0) > max

    /** An IBAN as stored: upper case, without spaces and hyphens. */
    fun normalizeIban(v: String?): String = (v ?: "").uppercase().replace(IBAN_NOISE, "")

    /** A BIC as stored: upper case without spaces. */
    fun normalizeBic(v: String?): String = (v ?: "").uppercase().replace(BIC_NOISE, "")

    /** ISO 13616: length, pattern and check digits (of a normalised IBAN). */
    fun validIban(ib: String): Boolean {
        if (ib.length !in 15..34 || !IBAN.matches(ib)) return false
        var rest = 0
        for (ch in ib.substring(4) + ib.substring(0, 4)) {
            val digits = if (ch.isDigit()) ch.toString() else (ch - 'A' + 10).toString()
            for (d in digits) rest = (rest * 10 + (d - '0')) % 97
        }
        return rest == 1
    }

    fun validBic(bi: String): Boolean = BIC.matches(bi)

    /** The IBAN in groups of four, as shown. */
    fun ibanGroups(ib: String?): String = normalizeIban(ib).chunked(4).joinToString(" ")

    /** A PayPal handle as stored (the bare name), or null if it is neither a name nor a paypal.me link. */
    fun paypalName(v: String?): String? {
        val s = (v ?: "").trim()
        val name = PAYPAL_LINK.find(s)?.groupValues?.get(1) ?: s
        return name.takeIf { PAYPAL_NAME.matches(it) }
    }

    /** A Lightning address as stored (lower case), or null. */
    fun lightningAddress(v: String?): String? {
        val s = (v ?: "").trim()
        return if (MAIL.matches(s)) s.lowercase() else null
    }

    /** The checks of social media, messengers, bank accounts and payment handles (docs/profile-fields-draft.md §1). */
    private fun validNewLists(p: JSONObject): Boolean {
        filter(p, "sm") { !blank(it.opt("u")) }
        for (e in Json.objects(p.optJSONArray("sm"))) {
            val u = e.getString("u").trim()
            if (u.length > 200 || u.contains(' ') || !typed(e, SOCIAL_TYPES)) return false // cleanText made all white space a space
        }
        filter(p, "im") { !blank(it.opt("h")) }
        for (e in Json.objects(p.optJSONArray("im"))) if (tooLong(e, "h", 100) || !typed(e, MESSENGER_TYPES)) return false
        filter(p, "ba") { !(blank(it.opt("ib")) && blank(it.opt("bi")) && blank(it.opt("ho")) && blank(it.opt("bn"))) }
        for (e in Json.objects(p.optJSONArray("ba"))) {
            val ib = normalizeIban(Json.str(e, "ib"))
            if (!validIban(ib)) return false
            e.put("ib", ib)
            if (!blank(e.opt("bi"))) {
                val bi = normalizeBic(Json.str(e, "bi"))
                if (!validBic(bi)) return false
                e.put("bi", bi)
            }
            if (tooLong(e, "ho", 100) || tooLong(e, "bn", 100) || !typed(e, BANK_TYPES)) return false
        }
        filter(p, "pa") { !blank(it.opt("v")) }
        for (e in Json.objects(p.optJSONArray("pa"))) {
            if (!typed(e, PAYMENT_TYPES)) return false
            when (e.opt("t")) {
                "PayPal" -> e.put("v", paypalName(Json.str(e, "v")) ?: return false)
                "Lightning" -> e.put("v", lightningAddress(Json.str(e, "v")) ?: return false)
                else -> if (tooLong(e, "v", 200)) return false
            }
        }
        val n = p.optJSONObject("n")
        for (f in PERSON_EXTRA) if (tooLong(n ?: JSONObject(), f, 64)) return false
        return true
    }

    private fun isBusiness(p: JSONObject) = p.opt("k") == BUSINESS

    private fun hoursEmpty(h: JSONObject): Boolean {
        val d = h.optJSONArray("d")
        val daysEmpty = d == null || (0 until d.length()).all { (d.opt(it) as? JSONArray)?.length()?.let { n -> n == 0 } ?: true }
        return daysEmpty && blank(h.opt("x"))
    }

    /** Keeps what the account type allows (MyContact.normalize). */
    fun normalize(p: JSONObject): JSONObject {
        val n = p.optJSONObject("n") ?: JSONObject().also { p.put("n", it) }
        if (isBusiness(p)) {
            for (f in PERSON + PERSON_EXTRA) n.remove(f)
            p.put("e", JSONArray())
            for (a in Json.objects(p.optJSONArray("a"))) a.optJSONObject("h")?.let { if (hoursEmpty(it)) a.remove("h") }
        } else {
            p.remove("k")
            n.remove("c")
            n.remove("lf")
            p.put("cp", JSONArray())
            for (a in Json.objects(p.optJSONArray("a"))) {
                a.remove("h")
                if (a.opt("t") in SITE_TYPES) a.put("t", "Work")
            }
        }
        return p
    }

    private fun entries(p: JSONObject): List<JSONObject> = LISTS.keys.flatMap { Json.objects(p.optJSONArray(it)) }

    private fun newId(): String {
        val b = ByteArray(9).also { random.nextBytes(it) }
        return B64.enc(b).replace('+', '-').replace('/', '_')
    }

    /** Every entry without an id, or with an id used before, gets a new random one. */
    fun assignIds(p: JSONObject): JSONObject {
        val seen = HashSet<String>()
        for (e in entries(p)) {
            val id = Json.str(e, "id")
            if (id == null || id in seen) {
                var fresh: String
                do fresh = newId() while (fresh in seen)
                e.put("id", fresh)
            }
            seen.add(e.getString("id"))
        }
        return p
    }

    /** Removes references to groups that do not exist (any more). */
    fun retainGroups(p: JSONObject, groupIds: Collection<String>): JSONObject {
        val keep = groupIds.toSet()
        for (e in entries(p)) {
            val g = e.optJSONArray("g") ?: continue
            val kept = Json.strings(g).filter { it in keep }
            if (kept.isEmpty()) e.remove("g") else e.put("g", Json.array(kept))
        }
        return p
    }

    private fun personLine(n: JSONObject) = PERSON.map { n.opt(it) }.filter { !blank(it) }.joinToString(" ") { it.toString().trim() }

    private fun siteName(a: JSONObject): String {
        val type = if (a.opt("t") == "Custom") a.opt("l") else a.opt("t")
        val typeText = if (blank(type)) "" else type.toString()
        val c = a.opt("c")
        return typeText + if (blank(c)) "" else (if (blank(type)) "" else ", ") + c
    }

    /** Switches the account type (MyContact.switchTo): returns the changes [{what, how, detail, t?, l?, name?}]. */
    fun switchKind(p: JSONObject, target: String, allGroups: List<String>): JSONArray {
        val changes = JSONArray()
        val toBusiness = target == BUSINESS
        if (toBusiness == isBusiness(p)) return changes
        fun change(what: String, how: String, detail: Any?, t: Any? = null, l: Any? = null, name: Any? = null) {
            val c = JSONObject().put("what", what).put("how", how).put("detail", detail ?: JSONObject.NULL)
            put(c, "t", t.takeIf { it != JSONObject.NULL })
            put(c, "l", l.takeIf { it != JSONObject.NULL })
            put(c, "name", name.takeIf { it != JSONObject.NULL })
            changes.put(c)
        }
        val n = p.optJSONObject("n") ?: JSONObject().also { p.put("n", it) }
        if (toBusiness) {
            if (PERSON.any { !blank(n.opt(it)) }) {
                val cp = Json.objects(p.optJSONArray("cp")).toMutableList()
                cp.add(0, JSONObject().put("t", "General").put("nm", personLine(n)).put("g", Json.array(allGroups)))
                p.put("cp", Json.array(cp))
                change("name", "converted", personLine(n))
            }
            for (e in Json.objects(p.optJSONArray("e"))) {
                if (e.opt("t") == "Birthday") change("birthday", "lost", e.opt("d")) else change("date", "lost", e.opt("d"), e.opt("t"), e.opt("l"))
            }
            val company = Json.objects(p.optJSONArray("o")).map { it.opt("c") }.firstOrNull { !blank(it) }
            if (company != null && blank(n.opt("c"))) {
                n.put("c", company)
                change("company", "converted", company)
            }
            for (f in PERSON + PERSON_EXTRA) n.remove(f)
            p.put("e", JSONArray())
            p.put("k", BUSINESS)
        } else {
            for (c in Json.objects(p.optJSONArray("cp"))) {
                val role = if (c.opt("t") == "Custom") c.opt("l") else c.opt("t")
                change("contactPerson", "lost", role.toString() + if (blank(c.opt("nm"))) "" else ": " + c.opt("nm"), c.opt("t"), c.opt("l"), c.opt("nm"))
            }
            for (a in Json.objects(p.optJSONArray("a"))) {
                a.optJSONObject("h")?.let { if (!hoursEmpty(it)) change("hours", "lost", siteName(a), a.opt("t"), a.opt("l"), a.opt("c")) }
                if (a.opt("t") in SITE_TYPES) change("site", "converted", siteName(a), a.opt("t"), a.opt("l"), a.opt("c"))
            }
            if (!blank(n.opt("c"))) {
                val org = JSONObject().put("c", n.get("c").toString() + if (blank(n.opt("lf"))) "" else " " + n.opt("lf"))
                    .put("t", "Work").put("g", Json.array(allGroups))
                val o = Json.objects(p.optJSONArray("o")).toMutableList()
                o.add(0, org)
                p.put("o", Json.array(o))
                change("company", "converted", org.get("c"))
            }
            p.remove("k")
            normalize(p)
        }
        assignIds(p)
        return changes
    }

    /**
     * The view one group sees (ViewRenderer): the entries visible to the group, without their group lists; photo the
     * group sees ({id, k, t}) or null. names: for a group answering a company's data request, the parts of the name
     * object it may see (an allow-list, security review B4), with only the attestations of the name types they make
     * up; null: the whole name object (ordinary groups).
     *
     * A mail entry with individual addresses (al, docs/alias-mail-draft.md §3) shows as {id, t, al: 1}: each recipient
     * gets its own address in its mailbox key. A public page has no mailbox key: [aliases] (entry id → {a, vf}) puts
     * the page's own address into its view instead.
     */
    fun renderView(profile: JSONObject, groupId: String, photo: JSONObject? = null, names: Set<String>? = null, aliases: Map<String, JSONObject>? = null): String {
        val c = Json.copy(profile)
        for (list in LISTS.keys) {
            var visible = Json.objects(c.optJSONArray(list)).filter { e -> Json.strings(e.optJSONArray("g")).contains(groupId) }
            for (e in visible) e.remove("g")
            if (list == "m") visible = visible.map { e ->
                if (!e.has("al")) return@map e
                val given = aliases?.get(e.optString("id"))
                val a = given?.opt("a") as? String
                if (given == null || a.isNullOrEmpty()) Alias.placeholder(e)
                else JSONObject().also { out ->
                    // a public page's own address: {id, t, l?, a, vf?}
                    e.opt("id")?.let { out.put("id", it) }
                    e.opt("t")?.let { out.put("t", it) }
                    e.opt("l")?.takeIf { it != JSONObject.NULL }?.let { out.put("l", it) }
                    out.put("a", a)
                    given.optJSONArray("vf")?.takeIf { it.length() > 0 }?.let { out.put("vf", Json.copy(it)) }
                }
            }
            if (visible.isNotEmpty()) c.put(list, Json.array(visible)) else c.remove(list)
        }
        if (names != null) {
            val n = c.optJSONObject("n") ?: JSONObject()
            val kept = JSONObject()
            for (f in NAME_FIELDS) if (f in names && n.has(f)) kept.put(f, n.get(f))
            val types = NAME_TYPES.filter { t -> nameParts(t).any { it in names } }.toSet()
            val vf = Json.objects(n.optJSONArray("vf")).filter { v ->
                try {
                    JSONObject(v.optString("st")).optString("t") in types
                } catch (_: Exception) {
                    false
                }
            }
            if (vf.isNotEmpty()) kept.put("vf", Json.array(vf))
            c.put("n", kept)
        }
        val view = JSONObject().put("c", c).put("v", VIEW_FORMAT)
        if (photo != null) view.put("ph", photo)
        return Json.canonical(view)
    }

    /** The profile as the old route answered it: every list present, also when empty. */
    fun withLists(p: JSONObject): JSONObject {
        val out = JSONObject().put("n", p.optJSONObject("n") ?: JSONObject())
        for (list in LISTS.keys) out.put(list, p.optJSONArray(list) ?: JSONArray())
        if (p.has("k")) out.put("k", p.get("k"))
        return out
    }
}
