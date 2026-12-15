package monster.mycontact.android.e2e

import com.google.i18n.phonenumbers.PhoneNumberUtil
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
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
    /** Addressing, business and family fields (docs/profile-more-draft.md §1, §7). */
    val ADDRESS_FORMS = listOf("formal", "informal")
    val LANGUAGE_LEVELS = listOf("native", "fluent", "basic")
    val TAX_TYPES = listOf("VAT", "TaxNumber", "Register", "Custom")
    val RELATION_TYPES = listOf("Partner", "Child", "Parent", "Sibling", "Relative", "Friend", "Custom")
    val SIZE_TYPES = listOf("Clothing", "Shoes", "Ring", "Custom")
    const val MAX_LANGUAGES = 10
    const val MAX_BOOKING = 3
    const val MAX_WISHLIST = 5
    const val MAX_RELATIONS = 20
    const val MAX_SIZES = 10
    const val MAX_TAX = 10
    const val MAX_PRONOUNS = 32
    const val MAX_ABOUT = 500
    const val MAX_REACH_NOTE = 200
    const val MAX_AWAY = 300
    const val MAX_AWAY_CONTACT = 200
    private const val MAX_LABEL = 64
    private const val MAX_NAME = 64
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
        // public keys (docs/pgp-keys-draft.md §1): ky, the armored key or PEM, keeps its line breaks (cleanEntry)
        PublicKeys.LIST to listOf("fp", "u"),
        // docs/profile-more-draft.md: nickname and form of address per group (one entry per group), languages, booking
        // links, business identifiers, relations, wishlist links, sizes
        "nn" to listOf("v"),
        "ad" to listOf("v"),
        "lg" to listOf("c", "lv"),
        "bk" to listOf("u"),
        "tx" to listOf("v", "co"),
        "rl" to listOf("nm"),
        "wl" to listOf("u"),
        "sz" to listOf("v", "sy"),
    )
    /** Lists whose entries have no type; nn, ad and lg no label either. */
    private val UNTYPED = setOf("nn", "ad", "lg", "bk", "wl")
    private val UNLABELLED = setOf("nn", "ad", "lg")
    /** Lists of which one entry may be the preferred channel (pf). */
    val PREFERRABLE = listOf("p", "m", "im")
    /** One object each (not a list), with groups: reachability and the away notice. */
    val SINGLES = listOf("rh", "aw")
    /** Lists a business account does not have (docs/profile-more-draft.md §1). */
    private val PERSON_LISTS = listOf("nn", "ad", "rl", "wl", "sz")
    private val NAME_FIELDS = listOf("f", "g", "m", "p", "s", "c", "lf", "nn", "pg", "pf", "pr", "ad")
    /** Name fields of a private person only: nickname and phonetic name. */
    private val PERSON_EXTRA = listOf("nn", "pg", "pf")
    /** What a business account's name object does not have besides the person's name. */
    private val BUSINESS_DROPS = PERSON_EXTRA + listOf("pr", "ad")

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

    /** Markup out (a tag becomes a space), entities decoded. */
    private fun withoutMarkup(value: Any): String {
        val s = value.toString().replace(Regex("<[^>]*>"), " ")
        return Regex("&(#x?[0-9a-f]+|[a-z]+);", RegexOption.IGNORE_CASE).replace(s) { m ->
            val e = m.groupValues[1]
            if (e[0] == '#') {
                val code = if (e.length > 1 && e[1].lowercaseChar() == 'x') e.substring(2).toInt(16) else e.substring(1).toInt()
                String(Character.toChars(code))
            } else ENTITIES[e.lowercase()] ?: m.value
        }
    }

    private fun jsTrim(s: String): String = s.replace(Regex("^[$JS_SPACE]+|[$JS_SPACE]+$"), "")

    /** Text without markup, whitespace collapsed (as Jsoup's text() on the server). */
    fun cleanText(value: Any?): String? {
        if (value == null || value == JSONObject.NULL) return null
        return withoutMarkup(value).replace(JS_SPACES, " ").trim()
    }

    /**
     * Plain text that keeps its lines (about me, docs/profile-more-draft.md §7): markup out, whitespace collapsed within
     * each line, each line trimmed, at most one empty line in a row, no empty lines at either end; lines end with \n.
     */
    fun cleanMultiline(value: Any?): String? {
        if (value == null || value == JSONObject.NULL) return null
        return jsTrim(withoutMarkup(value).split(Regex("\r\n|\r|\n")).joinToString("\n") { jsTrim(it.replace(JS_SPACES, " ")) }
            .replace(Regex("\n{3,}"), "\n\n"))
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

    fun cleanHours(h: Any?): JSONObject? {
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

    /** Group ids from untrusted JSON: UUIDs only, lower case, each once. */
    private fun groupIds(raw: JSONArray): List<String> = Json.strings(raw).filter { UUID_RE.matches(it) }.map { it.lowercase() }.distinct()

    private fun cleanEntry(list: String, raw: JSONObject?): JSONObject {
        val e = JSONObject()
        if (list !in UNLABELLED) put(e, "l", cleanText(raw?.opt("l")))
        if (list !in UNTYPED) put(e, "t", raw?.opt("t")?.takeIf { it != JSONObject.NULL }?.toString())
        val id = raw?.opt("id")
        if (id is String && ID.matches(id)) e.put("id", id)
        val groups = raw?.opt("g") as? JSONArray
        put(e, "g", if (groups != null) Json.array(groupIds(groups)) else JSONArray())
        for (f in LISTS.getValue(list)) {
            val v = raw?.opt(f) ?: continue
            if (v == JSONObject.NULL) continue
            put(e, f, if (list == "e") v.toString().trim() else cleanText(v))
        }
        // the preferred channel (docs/profile-more-draft.md §1): a flag on a phone, mail or messenger entry
        if (list in PREFERRABLE && raw?.opt("pf") == true) e.put("pf", true)
        // the groups that see a date's year (§1b): a subset of g; absent = all of g, [] = none
        if (list == "e") (raw?.opt("gy") as? JSONArray)?.let { gy ->
            val g = Json.strings(e.optJSONArray("g")).toSet()
            e.put("gy", Json.array(groupIds(gy).filter { it in g }))
        }
        if (list == "a" && raw?.opt("h") != null && raw.opt("h") != JSONObject.NULL) e.put("h", cleanHours(raw.opt("h")))
        // the armored key or PEM keeps its line breaks (checked and normalised by validate)
        if (list == PublicKeys.LIST) (raw?.opt("ky") as? String)?.takeIf { it.isNotBlank() }?.let { e.put("ky", it) }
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
        put(n, "ab", cleanMultiline(raw?.optJSONObject("n")?.opt("ab")))
        Verify.cleanVf(raw?.optJSONObject("n")?.opt("vf"))?.let { n.put("vf", it) }
        p.put("n", n)
        for (list in LISTS.keys) p.put(list, JSONArray().also { a -> Json.objects(raw?.optJSONArray(list)).forEach { a.put(cleanEntry(list, it)) } })
        raw?.optJSONObject("rh")?.let { p.put("rh", cleanReach(it)) }
        raw?.optJSONObject("aw")?.let { p.put("aw", cleanAway(it)) }
        if (raw?.opt("k") == BUSINESS) p.put("k", BUSINESS)
        return p
    }

    private fun text(v: Any?): String? = v?.takeIf { it != JSONObject.NULL }?.toString()?.trim()

    /** Reachability (§1 rh): hours as an address's (a.h), the time zone, a note, the groups. */
    private fun cleanReach(raw: JSONObject): JSONObject {
        val out = cleanHours(raw)!!
        put(out, "tz", text(raw.opt("tz")))
        put(out, "g", (raw.opt("g") as? JSONArray)?.let { Json.array(groupIds(it)) } ?: JSONArray())
        return out
    }

    /** The away notice (§1 aw): the text (x), the last day (until, YYYY-MM-DD), whom to contact meanwhile (c), the groups. */
    private fun cleanAway(raw: JSONObject): JSONObject {
        val out = JSONObject()
        put(out, "x", cleanText(raw.opt("x")))
        put(out, "until", text(raw.opt("until")))
        put(out, "c", cleanText(raw.opt("c")))
        put(out, "g", (raw.opt("g") as? JSONArray)?.let { Json.array(groupIds(it)) } ?: JSONArray())
        return out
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

    fun validHours(h: JSONObject, maxNote: Int = 300): Boolean {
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
        return x == null || x.length <= maxNote
    }

    /** An IANA zone name as written (Area/Location, case as in the database, or UTC), docs/profile-more-draft.md §7. */
    private val ZONE = Regex("^(?:[A-Z][A-Za-z_]*(?:/[A-Z0-9][A-Za-z0-9_+-]*){1,2}|UTC)$")

    /** A time zone name of that form that the platform knows (ZoneId). */
    fun validTimeZone(tz: Any?): Boolean {
        if (tz !is String || tz.length > 64 || !ZONE.matches(tz)) return false
        return try {
            ZoneId.of(tz)
            true
        } catch (_: Exception) {
            false
        }
    }

    /** The time zones to choose from: the platform's list, UTC first. */
    fun timeZones(): List<String> = listOf("UTC") + ZoneId.getAvailableZoneIds().filter { it != "UTC" && ZONE.matches(it) }.sorted()

    private val LANGUAGE = Regex("^([a-zA-Z]{2,3})(?:-([a-zA-Z]{4}))?(?:-([a-zA-Z]{2}|[0-9]{3}))?$")

    /** A language code (BCP 47: language, optional script and region; "_" read as "-") in its usual case, or null. */
    fun normalizeLanguage(code: Any?): String? {
        val m = LANGUAGE.matchEntire(jsTrim(code?.takeIf { it != JSONObject.NULL }?.toString() ?: "").replace('_', '-')) ?: return null
        val (language, script, region) = m.destructured
        var out = language.lowercase()
        if (script.isNotEmpty()) out += "-" + script[0].uppercaseChar() + script.substring(1).lowercase()
        if (region.isNotEmpty()) out += "-" + region.uppercase()
        return out
    }

    private val VAT = Regex("^(AT|BE|BG|CY|CZ|DE|DK|EE|EL|GR|ES|FI|FR|HR|HU|IE|IT|LT|LU|LV|MT|NL|PL|PT|RO|SE|SI|SK|XI)((?=[0-9A-Z+*]*[0-9])[0-9A-Z+*]{2,12})$")
    private val VAT_NOISE = Regex("[$JS_SPACE.-]")

    /** A VAT ID as stored: upper case without spaces, dots and hyphens. */
    fun normalizeVat(raw: Any?): String = (raw?.takeIf { it != JSONObject.NULL }?.toString() ?: "").uppercase().replace(VAT_NOISE, "")

    /** A VAT ID as VIES takes it (the server's Verification.vatParts): [country (GR → EL), number], or null. */
    fun vatParts(raw: Any?): List<String>? {
        val m = VAT.matchEntire(normalizeVat(raw)) ?: return null
        return listOf(if (m.groupValues[1] == "GR") "EL" else m.groupValues[1], m.groupValues[2])
    }

    fun validVat(raw: Any?): Boolean = vatParts(raw) != null

    private val SCHEME_PREFIX = Regex("^[a-z][a-z0-9+.-]*://", RegexOption.IGNORE_CASE)
    private val HTTPS = Regex("^https://", RegexOption.IGNORE_CASE)

    /** A booking or wishlist link (§1 bk, wl): https only, "https://" added when no scheme is given; null if not valid. */
    fun httpsUrl(value: Any?): String? {
        var v = (value?.takeIf { it != JSONObject.NULL }?.toString() ?: "").trim()
        if (!SCHEME_PREFIX.containsMatchIn(v)) v = "https://$v"
        return v.takeIf { HTTPS.containsMatchIn(it) && it.length <= 200 && URL.matches(it) }
    }

    private val DAY = Regex("^(\\d{4})-(\\d{2})-(\\d{2})$")

    /** A day with its year (YYYY-MM-DD) that exists, from 1900 on (the away notice's last day). */
    fun validDay(value: String?): Boolean {
        val m = DAY.matchEntire(value ?: "") ?: return false
        val (y, mo, d) = m.destructured
        if (y.toInt() < 1900) return false
        return try {
            LocalDate.of(y.toInt(), mo.toInt(), d.toInt())
            true
        } catch (_: Exception) {
            false
        }
    }

    /** Today in the local time zone as YYYY-MM-DD. */
    fun localDate(): String = LocalDate.now().toString()

    /** An away notice is shown up to and including its last day (today: YYYY-MM-DD); one without a last day always. */
    fun awayActive(aw: JSONObject?, today: String = localDate()): Boolean {
        if (aw == null || blank(aw.opt("x"))) return false
        val until = aw.opt("until")
        return blank(until) || until.toString() >= today
    }

    /** No group in two entries' g (nn, ad: one value per group). */
    private fun onePerGroup(list: List<JSONObject>): Boolean {
        val seen = HashSet<String>()
        for (e in list) for (g in Json.strings(e.optJSONArray("g"))) if (!seen.add(g)) return false
        return true
    }

    /** A list with blank main values dropped; false when it has more than max entries or one fails check (which may normalise). */
    private fun checkList(p: JSONObject, list: String, main: String, max: Int, check: (JSONObject) -> Boolean): Boolean {
        filter(p, list) { !blank(it.opt(main)) }
        val entries = Json.objects(p.optJSONArray(list))
        return entries.size <= max && entries.all(check)
    }

    /** A label within the limit (optional). */
    private fun labelShort(e: JSONObject) = (Json.str(e, "l")?.length ?: 0) <= MAX_LABEL

    private fun checkHttps(e: JSONObject): Boolean {
        val u = httpsUrl(e.opt("u")) ?: return false
        e.put("u", u)
        return labelShort(e)
    }

    private fun checkTax(e: JSONObject): Boolean {
        if (!typed(e, TAX_TYPES) || tooLong(e, "v", 64)) return false
        if (e.opt("t") == "VAT") {
            if (!validVat(e.opt("v"))) return false
            e.put("v", normalizeVat(e.opt("v")))
        }
        val co = Json.str(e, "co")
        if (e.opt("t") != "TaxNumber" || blank(co)) e.remove("co")
        else if (!Regex("^[A-Za-z]{2}$").matches(co!!)) return false
        else e.put("co", co.uppercase())
        return true
    }

    private fun checkLanguage(e: JSONObject): Boolean {
        val c = normalizeLanguage(e.opt("c")) ?: return false
        e.put("c", c)
        return e.opt("lv") in LANGUAGE_LEVELS
    }

    /** The checks of docs/profile-more-draft.md §1–§1b; normalises languages, links, VAT IDs. False: refuse. */
    private fun validMore(p: JSONObject): Boolean {
        val n = p.optJSONObject("n") ?: JSONObject()
        if (tooLong(n, "pr", MAX_PRONOUNS) || tooLong(n, "ab", MAX_ABOUT)) return false
        if (n.has("ad") && n.opt("ad") !in ADDRESS_FORMS) return false
        if (!checkList(p, "nn", "v", Int.MAX_VALUE) { !tooLong(it, "v", MAX_NAME) } || !onePerGroup(Json.objects(p.optJSONArray("nn")))) return false
        if (!checkList(p, "ad", "v", Int.MAX_VALUE) { it.opt("v") in ADDRESS_FORMS } || !onePerGroup(Json.objects(p.optJSONArray("ad")))) return false
        if (PREFERRABLE.sumOf { l -> Json.objects(p.optJSONArray(l)).count { it.opt("pf") == true } } > 1) return false
        p.optJSONObject("rh")?.let { rh ->
            if (hoursEmpty(rh) && blank(rh.opt("tz"))) p.remove("rh")
            else if (!validTimeZone(rh.opt("tz")) || !validHours(rh, MAX_REACH_NOTE)) return false
        }
        p.optJSONObject("aw")?.let { aw ->
            if (blank(aw.opt("x"))) p.remove("aw")
            else if (tooLong(aw, "x", MAX_AWAY) || tooLong(aw, "c", MAX_AWAY_CONTACT) || (aw.has("until") && !validDay(Json.str(aw, "until")))) return false
        }
        if (!checkList(p, "lg", "c", MAX_LANGUAGES, ::checkLanguage)) return false
        if (!checkList(p, "bk", "u", MAX_BOOKING, ::checkHttps)) return false
        if (!checkList(p, "wl", "u", MAX_WISHLIST, ::checkHttps)) return false
        if (!checkList(p, "tx", "v", MAX_TAX, ::checkTax)) return false
        if (!checkList(p, "rl", "nm", MAX_RELATIONS) { typed(it, RELATION_TYPES) && !tooLong(it, "nm", 100) }) return false
        return checkList(p, "sz", "v", MAX_SIZES) { typed(it, SIZE_TYPES) && !tooLong(it, "v", 32) && !tooLong(it, "sy", 16) }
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
        if (!validMore(p)) return false
        if (!PublicKeys.validKeys(p)) return false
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

    /** Keeps what the account type allows (MyContact.normalize); an away notice whose last day is before [today] goes. */
    fun normalize(p: JSONObject, today: String = localDate()): JSONObject {
        val n = p.optJSONObject("n") ?: JSONObject().also { p.put("n", it) }
        // an away notice whose last day is past is removed (docs/profile-more-draft.md §1 aw)
        if (p.has("aw") && !awayActive(p.optJSONObject("aw"), today)) p.remove("aw")
        if (isBusiness(p)) {
            for (f in PERSON + BUSINESS_DROPS) n.remove(f)
            p.put("e", JSONArray())
            for (list in PERSON_LISTS) p.put(list, JSONArray())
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

    /** Removes references to groups that do not exist (any more); an emptied gy stays [] (nobody sees the year). */
    fun retainGroups(p: JSONObject, groupIds: Collection<String>): JSONObject {
        val keep = groupIds.toSet()
        for (e in entries(p) + SINGLES.mapNotNull { p.optJSONObject(it) }) {
            e.optJSONArray("gy")?.let { gy -> e.put("gy", Json.array(Json.strings(gy).filter { it in keep })) }
            val g = e.optJSONArray("g") ?: continue
            val kept = Json.strings(g).filter { it in keep }
            if (kept.isEmpty()) e.remove("g") else e.put("g", Json.array(kept))
        }
        return p
    }

    /**
     * The nickname and the form of address of the name object (n.nn, n.ad) become the per-group lists nn and ad
     * (docs/profile-more-draft.md §1a) for all the given groups; with the lists there, the name object's values go. Run
     * before a save (and when the profile is loaded for editing); returns the profile.
     */
    // ------------------------------------------------------------------ received views (security review K1–K16)

    /**
     * Characters never kept in text from others: C0 and C1 controls (line breaks too, besides the one kept by
     * multi-line text), the line and paragraph separators and the bidi controls (the web's UNSAFE_CHARS).
     */
    val UNSAFE_CHARS = Regex("[\\u0000-\\u0009\\u000B-\\u001F\\u007F-\\u009F\\u061C\\u200E\\u200F\\u202A-\\u202E\\u2066-\\u2069\\u2028\\u2029]")
    private val TYPE_NAME = Regex("^[A-Za-z][A-Za-z ]{0,31}$")
    private const val MAX_RECEIVED = 50
    private const val MAX_DATES = 10
    private val USER_INFO = Regex("^[a-z0-9._%+~-]+(?::[a-z0-9._%+~-]*)?@", RegexOption.IGNORE_CASE)
    private val HTTP_PREFIX = Regex("^https?://", RegexOption.IGNORE_CASE)
    private val WHITE = Regex("[$JS_SPACE]")

    /** Text without markup and unsafe characters, or null (not a string or number, blank, longer than max). */
    private fun receivedText(value: Any?, max: Int = 200): String? {
        if (value !is String && value !is Number) return null
        val v = (cleanText(value) ?: "").replace(UNSAFE_CHARS, "").trim()
        return v.takeIf { it.isNotEmpty() && it.length <= max }
    }

    /** A list from others: entries that are objects, at most max. */
    private fun receivedList(raw: Any?, max: Int): List<JSONObject> = (raw as? JSONArray)?.let { a -> (0 until a.length()).mapNotNull { a.opt(it) as? JSONObject }.take(max) } ?: emptyList()

    /** The entry's l, t and id as others may send them; types: the list's types (null: any type name). */
    private fun receivedBase(list: String, raw: JSONObject, types: Collection<String>?, loose: Boolean): JSONObject? {
        val e = JSONObject()
        if (list !in UNTYPED && !(loose && (raw.opt("t") == null || raw.opt("t") == JSONObject.NULL) && list != "e")) {
            val t = (raw.opt("t") as? String)?.takeIf { TYPE_NAME.matches(it) }
            if (t == null || (types != null && t !in types)) return null
            e.put("t", t)
        }
        if (list !in UNLABELLED) {
            val l = receivedText(raw.opt("l"), MAX_LABEL)
            if (l != null) e.put("l", l) else if (e.opt("t") == "Custom") return null
        }
        (raw.opt("id") as? String)?.takeIf { ID.matches(it) }?.let { e.put("id", it) }
        if (list in PREFERRABLE && raw.opt("pf") == true) e.put("pf", true)
        return e
    }

    /** A link others send: https, no user name or password (it hides the host), at most max characters; else null. */
    fun receivedHttps(value: Any?, max: Int = 200): String? {
        if (value !is String) return null
        val v = value.trim()
        if (UNSAFE_CHARS.containsMatchIn(v) || WHITE.containsMatchIn(v)) return null
        val u = httpsUrl(v) ?: return null
        if (u.length > max) return null
        if (USER_INFO.containsMatchIn(u.replace(HTTP_PREFIX, ""))) return null
        return u
    }

    private fun phoneOrNull(v: String?): String? = try {
        formatPhone(v ?: "")
    } catch (_: IllegalArgumentException) {
        null
    }

    /** One field check per list: the main values, normalised; null drops the entry. */
    private fun receivedFields(list: String, e: JSONObject, r: JSONObject, loose: Boolean): JSONObject? = when (list) {
        // a phonebook keeps the numbers as its members wrote them (own contacts are looser): text checks only
        "p" -> (if (loose) (r.opt("n") as? String)?.let { receivedText(it, 40) } else phoneOrNull(receivedText(r.opt("n"), 40)))?.let { e.put("n", it) }
        "m" -> (r.opt("a") as? String)?.trim()?.takeIf { MAIL.matches(it) }?.let { a ->
            e.put("a", a)
            Verify.cleanVf(r.opt("vf"))?.let { e.put("vf", it) }
            e
        }
        "a" -> {
            for (f in listOf("s", "c", "co", "po", "pc", "r")) put(e, f, receivedText(r.opt(f)))
            (r.opt("ge") as? String)?.takeIf { Geo.valid(it) }?.let { e.put("ge", it) }
            val h = (r.opt("h") as? JSONObject)?.let { cleanHours(it) }
            if (h != null) {
                val x = receivedText(h.opt("x"), 300)
                if (x != null) h.put("x", x) else h.remove("x")
                if (validHours(h)) e.put("h", h)
            }
            Verify.cleanVf(r.opt("vf"))?.let { e.put("vf", it) }
            e.takeIf { listOf("s", "c", "co", "po", "pc", "r", "ge").any { f -> e.has(f) } }
        }
        "w" -> (r.opt("u") as? String)?.trim()?.takeIf { u ->
            u.isNotEmpty() && u.length <= 64 && URL.matches(u) && !USER_INFO.containsMatchIn(u.replace(HTTP_PREFIX, "")) // a user name hides the host
        }?.let { e.put("u", it) }
        "o" -> {
            for (f in LISTS.getValue("o")) put(e, f, receivedText(r.opt(f)))
            e.takeIf { LISTS.getValue("o").any { f -> e.has(f) } }
        }
        "e" -> (r.opt("d") as? String)?.trim()?.takeIf { validDate(it) }?.let { d ->
            e.put("d", d)
            if (e.opt("t") == "Birthday") Verify.cleanVf(r.opt("vf"))?.let { e.put("vf", it) }
            e
        }
        "cp" -> {
            put(e, "nm", receivedText(r.opt("nm")))
            (r.opt("m") as? String)?.trim()?.takeIf { MAIL.matches(it) }?.let { e.put("m", it) }
            val p = r.opt("p")
            if (p != null && p != JSONObject.NULL) {
                if (loose) put(e, "p", (p as? String)?.let { receivedText(it, 40) })
                else put(e, "p", phoneOrNull(receivedText(p, 40)))
            }
            e.takeIf { it.has("nm") || it.has("m") || it.has("p") }
        }
        // shown as text; ProfileLinks decides whether it gets a link (the network's host, no user name)
        "sm" -> (r.opt("u") as? String)?.trim()?.takeIf { it.isNotEmpty() && it.length <= 200 && !WHITE.containsMatchIn(it) && !UNSAFE_CHARS.containsMatchIn(it) }
            ?.let { e.put("u", it) }
        "im" -> receivedText(r.opt("h"), 100)?.let { e.put("h", it) }
        "ba" -> (r.opt("ib") as? String)?.let { normalizeIban(it) }?.takeIf { validIban(it) }?.let { ib ->
            e.put("ib", ib)
            (r.opt("bi") as? String)?.let { normalizeBic(it) }?.takeIf { validBic(it) }?.let { e.put("bi", it) }
            put(e, "ho", receivedText(r.opt("ho"), 100))
            put(e, "bn", receivedText(r.opt("bn"), 100))
            e
        }
        "pa" -> receivedText(r.opt("v"), 200)?.let { v -> when (e.opt("t")) {
            "PayPal" -> paypalName(v)
            "Lightning" -> lightningAddress(v)
            else -> v
        } }?.let { e.put("v", it) }
        // a key as sent: its fingerprint is never trusted, PublicKeys compares it with the key's own (K1)
        PublicKeys.LIST -> {
            val fp = receivedText(r.opt("fp"), 200) ?: ""
            val ky = (r.opt("ky") as? String)?.takeIf { it.isNotBlank() && it.length <= PublicKeys.MAX_INPUT }
            if (fp.isEmpty() && ky == null) null
            else {
                if (fp.isNotEmpty()) e.put("fp", fp)
                if (ky != null) e.put("ky", ky)
                put(e, "u", receivedHttps(r.opt("u")))
                e
            }
        }
        "lg" -> normalizeLanguage((r.opt("c") as? String) ?: "")?.let { c ->
            e.put("c", c)
            if (r.opt("lv") in LANGUAGE_LEVELS) e.put("lv", r.opt("lv"))
            e
        }
        "bk", "wl" -> receivedHttps(r.opt("u"))?.let { e.put("u", it) }
        "tx" -> receivedText(r.opt("v"), 64)?.let { v ->
            e.put("v", v)
            (r.opt("co") as? String)?.let { e.put("co", it) }
            e.takeIf { checkTax(it) }
        }
        "rl" -> receivedText(r.opt("nm"), 100)?.let { e.put("nm", it) }
        "sz" -> receivedText(r.opt("v"), 32)?.let { v ->
            e.put("v", v)
            put(e, "sy", receivedText(r.opt("sy"), 16))
            e
        }
        else -> null
    }

    /** The types a received entry may have (null: any type name, as the older lists). */
    private val RECEIVED_TYPES: Map<String, Collection<String>> = mapOf("e" to EVENT_TYPES, "cp" to ROLES, "sm" to SOCIAL_TYPES, "im" to MESSENGER_TYPES,
        "ba" to BANK_TYPES, "pa" to PAYMENT_TYPES, PublicKeys.LIST to PublicKeys.TYPES, "tx" to TAX_TYPES, "rl" to RELATION_TYPES, "sz" to SIZE_TYPES)
    private val RECEIVED_MAX = mapOf("e" to MAX_DATES, PublicKeys.LIST to PublicKeys.MAX, "lg" to MAX_LANGUAGES, "bk" to MAX_BOOKING, "wl" to MAX_WISHLIST,
        "rl" to MAX_RELATIONS, "sz" to MAX_SIZES, "tx" to MAX_TAX)

    /**
     * A view received from another account (or a public page) checked as the owner's own data is, but tolerant: what
     * does not pass is left out instead of refusing the whole view (security review 2026-12-15, the common cause; the
     * web's cleanReceived). Types, lengths, control and bidi characters, the MAIL pattern, the date pattern, https for
     * links; key entries rebuilt from their known fields (the fingerprint is compared with the key where it is shown).
     * Unknown fields go (raw lines too). null: not a view. loose: a phonebook entry (numbers as written, untyped kept).
     */
    fun cleanReceived(raw: Any?, loose: Boolean = false): JSONObject? {
        if (raw !is JSONObject) return null
        val c = JSONObject()
        val cn = JSONObject()
        c.put("n", cn)
        val n = raw.opt("n") as? JSONObject ?: JSONObject()
        for (f in listOf("f", "g", "m", "p", "s", "c", "lf")) put(cn, f, receivedText(n.opt(f)))
        for (f in PERSON_EXTRA) put(cn, f, receivedText(n.opt(f), MAX_NAME))
        put(cn, "pr", receivedText(n.opt("pr"), MAX_PRONOUNS))
        if (n.opt("ad") in ADDRESS_FORMS) cn.put("ad", n.opt("ad"))
        (n.opt("ab") as? String)?.let { ab -> (cleanMultiline(ab) ?: "").replace(UNSAFE_CHARS, "").takeIf { it.isNotEmpty() && it.length <= MAX_ABOUT }?.let { cn.put("ab", it) } }
        Verify.cleanVf(n.opt("vf"))?.let { cn.put("vf", it) }
        var preferred = false
        for (list in LISTS.keys) {
            if (list == "nn" || list == "ad") continue // a view has them in n
            val out = ArrayList<JSONObject>()
            for (r in receivedList(raw.opt(list), RECEIVED_MAX[list] ?: MAX_RECEIVED)) {
                val base = receivedBase(list, r, RECEIVED_TYPES[list], loose) ?: continue
                val e = receivedFields(list, base, r, loose) ?: continue
                // one preferred entry in the whole view
                if (e.optBoolean("pf") && preferred) e.remove("pf")
                if (e.optBoolean("pf")) preferred = true
                out.add(e)
            }
            if (list == "e") {
                val first = out.firstOrNull { it.opt("t") == "Birthday" }
                out.removeAll { it.opt("t") == "Birthday" && it !== first }
            }
            if (out.isNotEmpty()) c.put(list, Json.array(out))
        }
        (raw.opt("rh") as? JSONObject)?.let { r ->
            val rh = cleanReach(r)
            rh.remove("g")
            val x = receivedText(rh.opt("x"), MAX_REACH_NOTE)
            if (x != null) rh.put("x", x) else rh.remove("x")
            if (validTimeZone(rh.opt("tz")) && validHours(rh, MAX_REACH_NOTE)) c.put("rh", rh)
        }
        (raw.opt("aw") as? JSONObject)?.let { a ->
            receivedText(a.opt("x"), MAX_AWAY)?.let { x ->
                val aw = JSONObject().put("x", x)
                (a.opt("until") as? String)?.takeIf { validDay(it) }?.let { aw.put("until", it) }
                put(aw, "c", receivedText(a.opt("c"), MAX_AWAY_CONTACT))
                c.put("aw", aw)
            }
        }
        if (raw.opt("k") == BUSINESS) c.put("k", BUSINESS)
        return c
    }

    /**
     * A phonebook entry a member contributed ({n, nk, p, e, cp}, the server's reduction): checked as a received view
     * (cleanReceived, loose), numbers kept as the member wrote them; in e, besides dates, the mail objects older parts
     * carry ({a} or {e}, MAIL only). Unknown fields go. null: not an entry. The web's cleanPhonebookEntry.
     */
    fun cleanPhonebookEntry(raw: Any?): JSONObject? {
        val c = cleanReceived(raw, loose = true) ?: return null
        raw as JSONObject
        val out = JSONObject().put("n", c.getJSONObject("n"))
        receivedText(raw.opt("nk"), 100)?.let { out.put("nk", it) }
        for (f in listOf("p", "cp")) c.optJSONArray(f)?.let { out.put(f, it) }
        val e = Json.objects(c.optJSONArray("e")).toMutableList()
        for (r in receivedList(raw.opt("e"), MAX_RECEIVED)) {
            if ((r.opt("d") != null && r.opt("d") != JSONObject.NULL) || e.size >= MAX_RECEIVED) continue
            val key = if (r.opt("a") is String) "a" else if (r.opt("e") is String) "e" else null
            val a = key?.let { r.getString(it).trim() } ?: ""
            if (MAIL.matches(a)) e.add(JSONObject().put(key!!, a))
        }
        if (e.isNotEmpty()) out.put("e", Json.array(e))
        return out
    }

    /** More than one nickname or form of address (per group): every level, Simple too, edits them per group (§7). */
    fun perGroupAddressing(p: JSONObject?): Boolean = listOf("nn", "ad").any { (p?.opt(it) as? JSONArray)?.let { a -> a.length() > 1 } == true }

    /**
     * The ids of the account's ordinary groups (/api/getGroups' g records): not the team's group (t), no public page
     * (pub), no group answering a company's data request (br). Defaults that make a value visible start with these
     * (security review K5, K12).
     */
    fun plainGroups(records: List<JSONObject>): List<String> =
        records.filter { !truthy(it.opt("t")) && !truthy(it.opt("pub")) && !truthy(it.opt("br")) }.mapNotNull { Json.str(it, "u") }

    /** JavaScript truthiness of a JSON value (1, "r-123", true: set; 0, "", false, null: not). */
    fun truthy(x: Any?): Boolean = when (x) {
        null, JSONObject.NULL, false -> false
        is Number -> x.toDouble() != 0.0
        is String -> x.isNotEmpty()
        else -> true
    }

    /**
     * A group just created on Simple (docs/levels-draft.md §1, security review K5): the one nickname and the one form of
     * address that every other ordinary group sees ([others]: the ids of the account's other ordinary groups,
     * plainGroups) are seen by the new group too. Per-group values, values some ordinary group does not see, and new
     * groups that are not ordinary (the caller passes only ordinary ones) stay as they are. A save never widens.
     */
    fun joinNewGroup(p: JSONObject, others: Collection<String>, group: String?): JSONObject {
        for (k in listOf("nn", "ad")) {
            val a = p.opt(k) as? JSONArray ?: continue
            val e = if (a.length() == 1) a.opt(0) as? JSONObject else null
            if (e == null || group.isNullOrEmpty()) continue
            val g = Json.strings(e.optJSONArray("g"))
            if (group in g || others.isEmpty() || !others.all { it in g }) continue
            e.put("g", Json.array(g + group))
        }
        return p
    }

    fun upgradeProfile(p: JSONObject, allGroups: Collection<String>): JSONObject {
        val n = p.optJSONObject("n")
        for (key in listOf("nn", "ad")) {
            val list = p.optJSONArray(key) ?: JSONArray().also { p.put(key, it) }
            if (n == null || blank(n.opt(key))) continue
            if (list.length() == 0) list.put(JSONObject().put("v", n.get(key)).put("g", Json.array(allGroups.toList())))
            n.remove(key)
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
            // relations, wishlist links, sizes (docs/profile-more-draft.md §1): private accounts only
            for (r in Json.objects(p.optJSONArray("rl"))) change("family", "lost", r.opt("nm"), r.opt("t"), r.opt("l"))
            for (w in Json.objects(p.optJSONArray("wl"))) change("family", "lost", w.opt("u"))
            for (z in Json.objects(p.optJSONArray("sz"))) {
                change("family", "lost", listOf(z.opt("v"), z.opt("sy")).filter { !blank(it) }.joinToString(" "), z.opt("t"), z.opt("l"))
            }
            // nickname, form of address, pronouns, phonetic names (security review K14): private accounts only
            for (v in Json.objects(p.optJSONArray("nn")).map { it.opt("v") } + listOf(n.opt("nn"))) if (!blank(v)) change("nickname", "lost", v)
            for (v in Json.objects(p.optJSONArray("ad")).map { it.opt("v") } + listOf(n.opt("ad"))) if (!blank(v)) change("addressForm", "lost", v)
            if (!blank(n.opt("pr"))) change("pronouns", "lost", n.opt("pr"))
            if (!blank(n.opt("pg")) || !blank(n.opt("pf"))) change("phonetic", "lost", listOf(n.opt("pg"), n.opt("pf")).filter { !blank(it) }.joinToString(" "))
            for (f in PERSON + BUSINESS_DROPS) n.remove(f)
            for (list in PERSON_LISTS) p.put(list, JSONArray())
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
    fun renderView(profile: JSONObject, groupId: String, photo: JSONObject? = null, names: Set<String>? = null, aliases: Map<String, JSONObject>? = null,
                   today: String = localDate()): String {
        val c = Json.copy(profile)
        for (list in LISTS.keys) {
            var visible = Json.objects(c.optJSONArray(list)).filter { e -> Json.strings(e.optJSONArray("g")).contains(groupId) }
            for (e in visible) {
                if (list == "e") yearFor(e, groupId)
                e.remove("g")
            }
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
        // nickname and form of address: the group's entry goes with the name (§1a); without the lists, n.nn / n.ad as stored
        for (key in listOf("nn", "ad")) {
            if ((profile.optJSONArray(key)?.length() ?: 0) == 0) continue
            val n = c.optJSONObject("n") ?: JSONObject().also { c.put("n", it) }
            val own = c.optJSONArray(key)
            if (own != null) n.put(key, own.getJSONObject(0).opt("v")) else n.remove(key)
            c.remove(key)
        }
        // reachability and the away notice (the latter until its last day)
        for (key in SINGLES) {
            val x = c.optJSONObject(key)
            if (x != null && Json.strings(x.optJSONArray("g")).contains(groupId) && (key != "aw" || awayActive(x, today))) x.remove("g")
            else c.remove(key)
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
        for (key in SINGLES) p.optJSONObject(key)?.let { out.put(key, it) }
        if (p.has("k")) out.put("k", p.get("k"))
        return out
    }

    /**
     * A date as one group sees it (§1b): a group in g but not in gy gets it without the year (--MM-DD) and without its
     * attestations (they cover the full date). gy itself is not part of the view.
     */
    private fun yearFor(e: JSONObject, groupId: String) {
        val gy = e.optJSONArray("gy")
        val d = Json.str(e, "d") ?: ""
        if (gy != null && !Json.strings(gy).contains(groupId) && Regex("^\\d{4}-").containsMatchIn(d)) {
            e.put("d", "--" + d.substring(5))
            e.remove("vf")
        }
        e.remove("gy")
    }

    // ------------------------------------------------------------------ reachability (§2)

    /** The zone, or null when it is not a valid one. */
    private fun zone(tz: String?): ZoneId? = if (validTimeZone(tz)) ZoneId.of(tz) else null

    /** The reader's time zone. */
    fun ownTimeZone(): String = ZoneId.systemDefault().id

    /** The result of [reachability]: now null when no hours are given; day 0 = Monday. */
    data class Reach(val now: Boolean?, val time: String, val day: Int, val otherZone: Boolean)

    /**
     * Whether the owner of rh is reachable at an instant (ms) by their hours in their time zone: their local time HH:MM
     * and weekday, and whether their offset from UTC differs from the reader's (readerTz) at that instant; null
     * without a valid time zone. An interval holds from its start up to (not including) its end; 24:00 ends the day.
     */
    fun reachability(rh: JSONObject?, now: Long = System.currentTimeMillis(), readerTz: String = ownTimeZone()): Reach? {
        val z = zone(Json.str(rh ?: return null, "tz")) ?: return null
        val instant = Instant.ofEpochMilli(now)
        val local = instant.atZone(z)
        val time = local.hour.toString().padStart(2, '0') + ":" + local.minute.toString().padStart(2, '0')
        val day = local.dayOfWeek.value - 1
        val d = rh.optJSONArray("d")
        val days = (0 until 7).map { i -> Json.objects(d?.opt(i) as? JSONArray) }
        val reachable = if (days.any { it.isNotEmpty() }) days[day].any { (Json.str(it, "f") ?: "") <= time && time < (Json.str(it, "t") ?: "") } else null
        val reader = try {
            ZoneId.of(readerTz)
        } catch (_: Exception) {
            ZoneId.of("UTC")
        }
        return Reach(reachable, time, day, z.rules.getOffset(instant) != reader.rules.getOffset(instant))
    }

    private val DAY_CODES = listOf("Mo", "Tu", "We", "Th", "Fr", "Sa", "Su")

    /**
     * Hours as text for vCard X-REACHABLE (§3; the form of OpenStreetMap's opening_hours): days with the same intervals
     * joined ("Mo-Fr 09:00-17:00; Sa 10:00-12:00,13:00-14:00"), days without intervals left out; "" when there are none.
     */
    fun hoursText(d: JSONArray?): String {
        val days = (0 until 7).map { i -> Json.objects(d?.opt(i) as? JSONArray).joinToString(",") { "${it.optString("f")}-${it.optString("t")}" } }
        val parts = ArrayList<String>()
        var start = 0
        while (start < 7) {
            var end = start
            while (end + 1 < 7 && days[end + 1] == days[start]) end++
            if (days[start].isNotEmpty()) parts.add((if (start == end) DAY_CODES[start] else "${DAY_CODES[start]}-${DAY_CODES[end]}") + " " + days[start])
            start = end + 1
        }
        return parts.joinToString("; ")
    }

    private val HOURS_PART = Regex("^(Mo|Tu|We|Th|Fr|Sa|Su)(?:-(Mo|Tu|We|Th|Fr|Sa|Su))?[$JS_SPACE]+([^$JS_SPACE]+)$")
    private val HOURS_INTERVAL = Regex("^(\\d{2}:\\d{2})-(\\d{2}:\\d{2})$")

    /** hoursText read back: seven days of intervals, or null when the text is not of that form. */
    fun parseHoursText(text: String?): JSONArray? {
        val d = MutableList(7) { JSONArray() }
        val v = jsTrim(text ?: "")
        if (v.isEmpty()) return null
        for (part in v.split(Regex("[$JS_SPACE]*;[$JS_SPACE]*"))) {
            val m = HOURS_PART.matchEntire(part) ?: return null
            val from = DAY_CODES.indexOf(m.groupValues[1])
            val to = if (m.groupValues[2].isNotEmpty()) DAY_CODES.indexOf(m.groupValues[2]) else from
            if (to < from) return null
            val intervals = ArrayList<Pair<String, String>>()
            for (x in m.groupValues[3].split(',')) {
                val t = HOURS_INTERVAL.matchEntire(x) ?: return null
                val (f, e) = t.destructured
                if (!TIME.matches(f) || !TIME.matches(e) || f >= e) return null
                intervals.add(f to e)
            }
            for (i in from..to) d[i] = Json.array(intervals.map { (f, e) -> JSONObject().put("f", f).put("t", e) })
        }
        return Json.array(d)
    }
}
