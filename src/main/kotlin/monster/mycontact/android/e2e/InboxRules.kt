package monster.mycontact.android.e2e

import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.time.Instant
import java.time.LocalDate
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * The rules for inbox events (security review 2026-12-15: M1, M2, M3, M5; the web's W1–W4, W9, W13), as the web's
 * src/e2e/inboxrules.js, which is the reference; checked against inbox-vectors.json (a copy of the API repository's
 * dev/inbox-vectors.json). Everything an inbox entry carries was written by another account: it is read and merged
 * only through this file. Plain JVM, no Android (the company library and the proxy compile it too).
 *
 *  1. [read]: size cap, nesting cap before parsing, must be an object; [clean]: a UUID `f`, a known `type`, every
 *     field checked by type and length, names without control and bidi characters, unknown fields dropped.
 *  2. [apply]: an event only speaks for its sender, and only when I asked for it: `shared` needs a request of mine, an
 *     existing connection, a data request of mine or the team; `request`, `pb_request` and `dlg_request` need an open
 *     invite of mine, and what is granted comes from my record of that invite.
 *  3. [tidy], [fit]: the pending parts never grow past their caps (oldest first), nor past what the server stores.
 */
object InboxRules {
    const val PLAINTEXT_MAX = 8192 // bytes of an event's JSON text
    const val DEPTH_MAX = Json.MAX_DEPTH // nesting of [ and { in it
    const val NAME_MAX = 100 // code points: a name part, a display name, a label, a phonebook's name
    const val MAIL_MAX = 254
    const val REQ_MAX = 50 // list.req: share requests waiting (one per sender)
    const val PBR_MAX = 50 // list.pbr: phonebook requests waiting
    const val PBR_PER_SENDER = 5
    const val PBX_MAX = 100 // list.pbx: what members asked a manager to do
    const val PBX_PER_SENDER = 10
    const val DLI_MAX = 10 // list.dli: my open access links (with dlg: MAX_DELEGATES)
    const val PBI_MAX = 50 // list.pbi: my open phonebook links
    const val IN_PER_OWNER = 4 // list.in entries of one owner
    const val OUT_PER_RECIPIENT = 4 // list.out entries one recipient adds through my links
    const val SBW_MAX = 100
    const val NTS_MAX = 1000
    const val LINK_DAYS = 7L // access and phonebook links end after that (the server's INVITE_TTL)
    const val LIST_BUDGET = 560 * 1024 // bytes of the list's JSON text; the server takes 640 KiB sealed

    val PERMISSIONS = listOf("view", "answer", "profile", "groups", "invite", "connections", "contacts", "verify", "billing", "log", "access", "account")
    val NAME_FIELDS = listOf("f", "g", "m", "p", "s", "c", "lf", "nn", "pg", "pf", "pr", "ad")
    val TYPES = listOf(
        "accepted", "request", "shared", "out_added", "left", "removed", "request_closed", "request_withdrawn",
        "pb_request", "pb_cancelled", "pb_joined", "pb_rejected", "pb_removed", "pb_left", "pb_label",
        "dlg_request", "dlg_cancelled", "dlg_granted", "dlg_rejected", "dlg_changed", "dlg_removed", "dlg_left",
    )

    /** The parts the rules use, as arrays. */
    val PARTS = listOf("out", "in", "req", "sent", "inv", "pb", "pbr", "pbx", "dlg", "dlr", "dla", "sbw", "dli", "pbi")

    // all matched against the whole string
    private val UUID = Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    private val HASH = Regex("[0-9a-f]{64}") // a share invite's id (the token's hash)
    private val LINK_ID = Regex("[A-Za-z0-9_-]{16,43}") // an access or phonebook link's id (random, inside the sealed invite)
    private val EVENT_ID = Regex("[A-Za-z0-9_-]{1,32}")
    private val TIME = Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z")
    private val KEY = Regex("[A-Za-z0-9+/_-]{20,64}={0,2}")
    private val REQUEST_ID = Regex("[A-Za-z0-9_-]{12,32}")

    // JavaScript's white space and line terminators (String.trim, \s), spelled out: Java's and Kotlin's differ
    private const val JS_SPACE = "\\t\\n\\u000B\\f\\r \\u00A0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000\\uFEFF"
    private val MAIL = Regex("[^@$JS_SPACE]+@[^@$JS_SPACE]+")

    private fun jsSpace(c: Char): Boolean = c == ' ' || c in '\t'..'\r' || c == '\u00A0' || c == '\u1680' || c in '\u2000'..'\u200A' ||
        c == '\u2028' || c == '\u2029' || c == '\u202F' || c == '\u205F' || c == '\u3000' || c == '\uFEFF'

    private fun jsTrim(s: String): String {
        var a = 0
        var b = s.length
        while (a < b && jsSpace(s[a])) a++
        while (b > a && jsSpace(s[b - 1])) b--
        return s.substring(a, b)
    }

    /** C0 and C1 controls, the line and paragraph separators, the bidi controls (Contact's unsafe characters, line feed too). */
    private fun unsafe(c: Char): Boolean = c <= '\u001F' || c in '\u007F'..'\u009F' || c == '\u061C' || c == '\u200E' || c == '\u200F' ||
        c in '\u202A'..'\u202E' || c in '\u2066'..'\u2069' || c == '\u2028' || c == '\u2029'

    private val ISO: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC)

    /** The time as JavaScript's Date.toISOString writes it (always with milliseconds). */
    fun iso(ms: Long): String = ISO.format(Instant.ofEpochMilli(ms))

    /** As JavaScript's String(v) for what the list holds (null: ""). */
    private fun str(v: Any?): String = when (v) {
        null, JSONObject.NULL -> ""
        is String -> v
        is JSONObject -> "[object Object]"
        is Number -> Json.canonical(v)
        else -> v.toString()
    }

    private fun objects(list: JSONObject, part: String): List<JSONObject> = Json.objects(list.optJSONArray(part))

    fun find(list: JSONObject, part: String, field: String, value: Any?): JSONObject? =
        objects(list, part).firstOrNull { str(it.opt(field)) == str(value) }

    fun remove(list: JSONObject, part: String, field: String, value: Any?): Boolean {
        val a = list.optJSONArray(part) ?: return false
        for (i in 0 until a.length()) {
            val e = a.optJSONObject(i) ?: continue
            if (str(e.opt(field)) == str(value)) {
                a.remove(i)
                return true
            }
        }
        return false
    }

    private fun retain(list: JSONObject, part: String, keep: (JSONObject) -> Boolean): Int {
        val before = objects(list, part)
        val kept = before.filter(keep)
        list.put(part, Json.array(kept))
        return before.size - kept.size
    }

    private val RANDOM = java.security.SecureRandom()

    /** A new link id: 16 random bytes, base64url. */
    fun newLinkId(): String = B64.url(ByteArray(16).also { RANDOM.nextBytes(it) })

    /** When a link made now ends (ISO): [LINK_DAYS] from now. */
    fun linkEnd(now: Long = System.currentTimeMillis()): String = iso(now + LINK_DAYS * 86400000L)

    // ------------------------------------------------------------------ fields

    /**
     * Text from others: a string only; tab, line feed, vertical tab, form feed and carriage return become a blank, the
     * unsafe characters go, runs of blanks become one, trimmed, cut after max code points, trimmed again. "" for the rest.
     */
    fun text(value: Any?, max: Int = NAME_MAX): String {
        if (value !is String) return ""
        val sb = StringBuilder(minOf(value.length, 4096))
        var blank = false
        for (ch in value) {
            val c = if (ch == '\t' || ch == '\n' || ch == '\u000B' || ch == '\u000C' || ch == '\r') ' ' else ch
            if (c != ' ' && unsafe(c)) continue
            if (c == ' ' && blank) continue
            blank = c == ' '
            sb.append(c)
        }
        val v = jsTrim(sb.toString())
        if (v.length <= max) return v
        val end = if (v.codePointCount(0, v.length) <= max) v.length else v.offsetByCodePoints(0, max)
        return jsTrim(v.substring(0, end))
    }

    /** A name object ({g, f, c, ...}: known parts only, each cleaned), or null. */
    fun name(value: Any?): JSONObject? {
        if (value !is JSONObject) return null
        val out = JSONObject()
        for (f in NAME_FIELDS) {
            val v = text(value.opt(f))
            if (v.isNotEmpty()) out.put(f, v)
        }
        return if (out.length() > 0) out else null
    }

    private fun uuid(v: Any?): String? = (v as? String)?.lowercase()?.takeIf { UUID.matches(it) }

    private fun matching(v: Any?, pattern: Regex): String? = (v as? String)?.takeIf { pattern.matches(it) }

    private fun time(v: Any?, now: Long): String = matching(v, TIME) ?: iso(now)

    private fun optionalTime(v: Any?): Any = matching(v, TIME) ?: JSONObject.NULL

    private fun mail(v: Any?): String = text(v, MAIL_MAX).takeIf { MAIL.matches(it) } ?: ""

    /** The known permission names an array holds, in their canonical order. */
    fun permissions(v: Any?): JSONArray {
        val given = (v as? JSONArray)?.let { a -> (0 until a.length()).mapNotNull { a.opt(it) as? String }.toSet() } ?: emptySet()
        return Json.array(PERMISSIONS.filter { it in given })
    }

    /** A JSON number that is a whole one in [min, max] (JavaScript's Number.isInteger), or null. */
    private fun integer(v: Any?, min: Long, max: Long): Long? {
        val d = (v as? Number)?.toDouble() ?: return null
        if (d.isNaN() || d.isInfinite() || d != Math.floor(d) || d < min || d > max) return null
        return d.toLong()
    }

    /** The share-back a request offers: the requester's group key for me ({k, kv, p, g}), or null. */
    private fun shareBack(v: Any?): JSONObject? {
        if (v !is JSONObject) return null
        val k = matching(v.opt("k"), KEY) ?: return null
        val p = uuid(v.opt("p")) ?: return null
        val g = uuid(v.opt("g")) ?: return null
        val kv = integer(v.opt("kv"), 1, 1_000_000_000) ?: return null
        return JSONObject().put("k", k).put("kv", kv.toInt()).put("p", p).put("g", g)
    }

    /** The data request part of a `shared` event, cleaned (§7.14), or null. */
    fun dataRequest(v: Any?): JSONObject? {
        val dr = v as? JSONObject ?: return null
        val id = matching(dr.opt("id"), REQUEST_ID) ?: return null
        val out = JSONObject().put("id", id)
        val ref = text(dr.opt("ref"), 64)
        if (ref.isNotEmpty()) out.put("ref", ref)
        val f = JSONArray()
        for (x in Json.objects(dr.optJSONArray("f")).take(20)) {
            val e = x.opt("e")
            f.put(JSONObject().put("t", text(x.opt("t"), 16)).put("e", if (e == null || e == JSONObject.NULL) JSONObject.NULL else text(e, 64))
                .put("l", (integer(x.opt("l"), 0, 9) ?: 0).toInt()).put("s", text(x.opt("s"), 16)))
        }
        return out.put("f", f)
    }

    // ------------------------------------------------------------------ reading an entry

    /**
     * An opened box's plaintext as a cleaned event, or null: the entry is dropped. Never throws, also not an Error
     * (a deeply nested text never reaches the parser: Json.shallow, M1).
     */
    fun read(plaintext: ByteArray?, now: Long = System.currentTimeMillis()): JSONObject? {
        try {
            if (plaintext == null || plaintext.isEmpty() || plaintext.size > PLAINTEXT_MAX) return null
            val decoder = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
            var json = decoder.decode(ByteBuffer.wrap(plaintext)).toString()
            if (json.startsWith("\uFEFF")) json = json.substring(1) // as the web's TextDecoder
            if (!Json.shallow(json, DEPTH_MAX) || !json.trimStart(' ', '\t', '\n', '\r').startsWith("{")) return null
            return clean(Json.parse(json, DEPTH_MAX), now)
        } catch (e: Exception) {
            return null
        } catch (e: StackOverflowError) {
            return null
        } catch (e: OutOfMemoryError) {
            return null
        }
    }

    /**
     * The event with known fields only, each of its type; null if it is no object, has no UUID `f`, no id and time
     * (`i`, `t`), an unknown `type`, or lacks a field its type needs.
     */
    fun clean(raw: Any?, now: Long = System.currentTimeMillis()): JSONObject? {
        if (raw !is JSONObject) return null
        val f = uuid(raw.opt("f")) ?: return null
        val type = (raw.opt("type") as? String)?.takeIf { it in TYPES } ?: return null
        val i = matching(raw.opt("i"), EVENT_ID) ?: return null
        val t = raw.opt("t") as? Number ?: return null
        if (t.toDouble().isNaN() || t.toDouble().isInfinite()) return null
        val e = JSONObject().put("type", type).put("f", f).put("i", i).put("t", t)

        class Missing : Exception()
        fun need(field: String, value: String?) {
            e.put(field, value ?: throw Missing())
        }
        fun id(field: String) = need(field, uuid(raw.opt(field)))
        fun nameOf() = e.put("n", name(raw.opt("n")) ?: JSONObject.NULL)
        fun created() = e.put("c", time(raw.opt("c"), now))
        try {
            when (type) {
                "accepted" -> {
                    id("m"); id("r")
                    need("inv", matching(raw.opt("inv"), HASH))
                    nameOf(); created()
                }
                "request" -> {
                    id("r")
                    need("inv", matching(raw.opt("inv"), HASH))
                    nameOf(); created()
                    shareBack(raw.opt("sb"))?.let { e.put("sb", it) }
                }
                "shared" -> {
                    id("m"); id("o")
                    created()
                    dataRequest(raw.opt("dr"))?.let { e.put("dr", it) }
                }
                "out_added" -> {
                    id("m"); id("r")
                    nameOf(); created()
                }
                "left", "removed" -> id("m")
                "request_closed" -> id("o")
                "dlg_rejected" -> id("u")
                "request_withdrawn", "dlg_cancelled" -> id("r")
                "pb_request" -> {
                    id("pb"); id("r")
                    need("inv", matching(raw.opt("inv"), LINK_ID))
                    e.put("nm", text(raw.opt("nm"))).put("mail", mail(raw.opt("mail"))).put("l", text(raw.opt("l")))
                    created()
                }
                "pb_cancelled" -> {
                    id("pb"); id("r")
                }
                "pb_joined" -> {
                    id("pb"); id("s"); id("p")
                }
                "pb_rejected", "pb_removed" -> id("pb")
                "pb_left", "pb_label" -> {
                    id("pb"); id("s")
                    e.put("l", if (type == "pb_label") text(raw.opt("l")) else "")
                }
                "dlg_request" -> {
                    id("r")
                    need("inv", matching(raw.opt("inv"), LINK_ID))
                    e.put("nm", text(raw.opt("nm")))
                    created()
                }
                "dlg_granted" -> {
                    id("id"); id("u")
                    e.put("nm", text(raw.opt("nm"))).put("p", permissions(raw.opt("p"))).put("exp", optionalTime(raw.opt("exp")))
                }
                "dlg_changed" -> {
                    id("id")
                    e.put("p", permissions(raw.opt("p"))).put("exp", optionalTime(raw.opt("exp")))
                }
                "dlg_removed", "dlg_left" -> id("id")
            }
        } catch (x: Missing) {
            return null
        }
        return e
    }

    // ------------------------------------------------------------------ merging

    /** What [apply] needs besides the list: the time, my user id, the pinned team account, the data requests that are mine. */
    class Context(val now: Long = System.currentTimeMillis(), val me: String? = null, val team: String? = null, val requests: Set<String> = emptySet())

    /** The list's parts the rules use, as arrays. */
    fun parts(list: JSONObject): JSONObject {
        for (part in PARTS) if (list.opt(part) !is JSONArray) list.put(part, JSONArray())
        return list
    }

    /** Milliseconds of an ISO time as JavaScript's Date.parse reads the forms clients write, or null. */
    private fun millis(v: Any?): Long? {
        val s = v as? String ?: return null
        return try {
            Instant.parse(s).toEpochMilli()
        } catch (_: Exception) {
            try {
                OffsetDateTime.parse(s).toInstant().toEpochMilli()
            } catch (_: Exception) {
                try {
                    LocalDate.parse(s).atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli()
                } catch (_: Exception) {
                    null
                }
            }
        }
    }

    /** True for a link or invite of mine that has not ended. */
    fun open(entry: JSONObject?, now: Long): Boolean = entry != null && (millis(entry.opt("e")) ?: Long.MIN_VALUE) > now

    private fun orNull(v: Any?): Any = v ?: JSONObject.NULL

    /**
     * Merges one cleaned event into the list (each one idempotent). sender: the verified sender's id (the event's f).
     * Returns true if it was applied, false if a rule dropped it (the list is then unchanged); either way the entry
     * leaves the inbox.
     */
    fun apply(list: JSONObject, e: JSONObject?, sender: String, ctx: Context = Context()): Boolean {
        val now = ctx.now
        parts(list)
        if (e == null || e.opt("f") != sender) return false
        fun f(k: String): Any? = e.opt(k)?.takeIf { it != JSONObject.NULL }
        fun push(part: String, o: JSONObject) = list.getJSONArray(part).put(o)
        fun count(part: String, field: String) = objects(list, part).count { it.opt(field) == sender }
        when (val type = e.optString("type")) {
            "accepted" -> {
                // only through one of my open links that needs no approval, and only for the group of that link: else
                // anyone could add themselves as a recipient of any group (they would get its key at the next rotation)
                if (f("r") != sender) return false
                val inv = find(list, "inv", "id", f("inv"))
                if (!open(inv, now) || truthy(inv!!.opt("a"))) return false
                if (find(list, "out", "m", f("m")) != null) return true
                if (count("out", "r") >= OUT_PER_RECIPIENT) return false
                push("out", JSONObject().put("m", f("m")).put("r", sender).put("g", str(inv.opt("g"))).put("t", "person").put("n", orNull(f("n"))).put("c", f("c")))
                if (inv.opt("kind") == "single") remove(list, "inv", "id", f("inv"))
                return true
            }
            "request" -> {
                // only through one of my open links that asks for approval; the group is the link's, never the request's
                if (f("r") != sender) return false
                val inv = find(list, "inv", "id", f("inv"))
                if (!open(inv, now) || !truthy(inv!!.opt("a"))) return false
                remove(list, "req", "r", sender)
                val entry = JSONObject().put("r", sender).put("g", str(inv.opt("g"))).put("n", orNull(f("n"))).put("c", f("c")).put("inv", f("inv"))
                f("sb")?.let { entry.put("sb", it) }
                push("req", entry)
                return true
            }
            "shared" -> {
                if (f("o") != sender) return false
                val sent = find(list, "sent", "o", sender)
                // the answer to a data request of mine (§7.14)
                val dr = (f("dr") as? JSONObject)?.takeIf { (it.opt("id") as? String) in ctx.requests }
                val team = !ctx.team.isNullOrEmpty() && (sender == ctx.team || ctx.me == ctx.team) // everyone shares with the team account
                // only what I asked for: my request to them, a connection with them, my data request, the team
                if (sent == null && find(list, "out", "r", sender) == null && find(list, "in", "o", sender) == null && dr == null && !team) return false
                val known = find(list, "in", "m", f("m"))
                if (known != null) {
                    // the customer answered the request again: which entries answer which field now
                    if (known.opt("o") != sender) return false
                    if (dr != null) known.put("dr", dr)
                } else {
                    val entry = JSONObject().put("m", f("m")).put("o", sender).put("c", f("c"))
                    (sent?.opt("b") as? JSONArray)?.let { entry.put("b", Json.copy(it)) }
                    if (dr != null) entry.put("dr", dr)
                    val theirs = objects(list, "in").filter { it.opt("o") == sender }
                    if (theirs.size >= IN_PER_OWNER) remove(list, "in", "m", theirs[0].opt("m"))
                    push("in", entry)
                }
                // a share-back I offered with my request: the approver may now add itself as its recipient (out_added)
                if (sent != null && truthy(sent.opt("sg")) && find(list, "sbw", "o", sender) == null) {
                    push("sbw", JSONObject().put("o", sender).put("g", str(sent.opt("sg"))).put("c", f("c")))
                }
                remove(list, "sent", "o", sender)
                return true
            }
            "out_added" -> {
                // only the share-back I offered to this person, for the group I offered
                if (f("r") != sender) return false
                val offered = find(list, "sbw", "o", sender) ?: return false
                remove(list, "sbw", "o", sender)
                if (find(list, "out", "m", f("m")) == null) {
                    push("out", JSONObject().put("m", f("m")).put("r", sender).put("g", orNull(offered.opt("g"))).put("t", "person").put("n", orNull(f("n"))).put("c", f("c")))
                }
                return true
            }
            "left" -> {
                val entry = find(list, "out", "m", f("m"))
                if (entry == null || entry.opt("r") != sender) return false
                Alias.retire(list, entry) // its individual mail addresses stay known as retired (list.ald)
                remove(list, "out", "m", f("m"))
                return true
            }
            "removed" -> {
                // a customer ended the connection to me, a company (§7.14): the company portal confirms the notice
                val entry = find(list, "in", "m", f("m"))
                if (entry == null || entry.opt("o") != sender) return false
                remove(list, "in", "m", f("m"))
                val ref = (entry.opt("dr") as? JSONObject)?.opt("ref") ?: JSONObject.NULL
                val nts = Json.objects(list.optJSONArray("nts")) + JSONObject().put("m", orNull(entry.opt("m"))).put("o", sender).put("ref", ref).put("c", iso(now))
                list.put("nts", Json.array(nts.takeLast(NTS_MAX)))
                return true
            }
            "request_closed" -> return f("o") == sender && remove(list, "sent", "o", sender)
            "request_withdrawn" -> return f("r") == sender && remove(list, "req", "r", sender)
            // shared phonebooks (§7.9)
            "pb_request" -> {
                // only through one of my open links for that phonebook
                if (f("r") != sender) return false
                val link = find(list, "pbi", "id", f("inv"))
                if (!open(link, now) || link!!.opt("pb") != f("pb")) return false
                remove(list, "pbi", "id", f("inv")) // single use: whoever asks first
                retain(list, "pbr") { !(it.opt("pb") == f("pb") && it.opt("r") == sender) }
                push("pbr", JSONObject().put("pb", f("pb")).put("r", sender).put("nm", f("nm")).put("mail", f("mail")).put("l", f("l")).put("inv", f("inv")).put("c", f("c")))
                return true
            }
            "pb_cancelled" -> {
                if (f("r") != sender) return false
                return retain(list, "pbr") { !(it.opt("pb") == f("pb") && it.opt("r") == sender) } > 0
            }
            "pb_joined" -> {
                val entry = find(list, "pb", "id", f("pb"))
                if (entry == null || entry.opt("st") != "pending" || entry.opt("by") != sender) return false
                entry.put("st", "active").put("s", f("s")).put("p", f("p")).put("sg", 1)
                return true
            }
            "pb_rejected", "pb_removed" -> {
                val entry = find(list, "pb", "id", f("pb")) ?: return false
                // a pending request ends by whom I asked; a membership ends when my key is gone (checked when listing)
                if (entry.opt("st") == "pending") {
                    if (entry.opt("by") != sender) return false
                    remove(list, "pb", "id", f("pb"))
                } else if (type == "pb_removed") entry.put("chk", 1)
                else return false
                return true
            }
            "pb_left", "pb_label" -> {
                // a member asks me, a manager: only for a phonebook I am in (carried out only for the member of that slot)
                val entry = find(list, "pb", "id", f("pb"))
                if (entry == null || entry.opt("st") != "active") return false
                retain(list, "pbx") { !(it.opt("pb") == f("pb") && it.opt("r") == sender && it.opt("t") == type) }
                if (count("pbx", "r") >= PBX_PER_SENDER) return false
                push("pbx", JSONObject().put("pb", f("pb")).put("r", sender).put("t", type).put("s", f("s")).put("l", f("l")))
                return true
            }
            // delegated access (§7.11)
            "dlg_request" -> {
                // only through one of my open access links; what would be granted is what my link says, never the request
                if (f("r") != sender) return false
                val link = find(list, "dli", "id", f("inv"))
                if (!open(link, now)) return false
                remove(list, "dli", "id", f("inv")) // single use: whoever asks first
                remove(list, "dlr", "r", sender)
                push("dlr", JSONObject().put("r", sender).put("nm", f("nm")).put("inv", f("inv")).put("p", permissions(link!!.opt("p")))
                    .put("exp", optionalTime(link.opt("exp"))).put("c", f("c")))
                return true
            }
            "dlg_cancelled" -> return f("r") == sender && remove(list, "dlr", "r", sender)
            "dlg_granted" -> {
                val entry = find(list, "dla", "u", sender)
                if (entry == null || f("u") != sender) return false
                entry.put("st", "active").put("id", f("id")).put("nm", f("nm")).put("p", orNull(f("p"))).put("exp", orNull(f("exp")))
                return true
            }
            "dlg_rejected" -> return f("u") == sender && remove(list, "dla", "u", sender)
            "dlg_changed" -> {
                val entry = find(list, "dla", "id", f("id"))
                if (entry == null || entry.opt("u") != sender) return false
                entry.put("p", orNull(f("p"))).put("exp", orNull(f("exp")))
                return true
            }
            "dlg_removed" -> {
                val entry = find(list, "dla", "id", f("id"))
                if (entry == null || entry.opt("u") != sender) return false
                remove(list, "dla", "id", f("id"))
                return true
            }
            "dlg_left" -> {
                val entry = find(list, "dlg", "id", f("id"))
                if (entry == null || entry.opt("u") != sender) return false
                remove(list, "dlg", "id", f("id"))
                return true
            }
            else -> return false
        }
    }

    /** As JavaScript's truthiness for what a list entry holds. */
    private fun truthy(v: Any?): Boolean = when (v) {
        null, JSONObject.NULL, false, "" -> false
        is Number -> v.toDouble() != 0.0 && !v.toDouble().isNaN()
        else -> true
    }

    // ------------------------------------------------------------------ the pending parts stay small

    /** The newest max entries (by c; the order of the others is kept). */
    private fun newest(array: List<JSONObject>, max: Int): List<JSONObject> {
        if (array.size <= max) return array
        val drop = array.indices.sortedWith { a, b -> str(array[a].opt("c")).compareTo(str(array[b].opt("c"))) }.take(array.size - max).toSet()
        return array.filterIndexed { i, _ -> i !in drop }
    }

    /** At most max entries per value of field, the later ones kept. */
    private fun perSender(array: List<JSONObject>, field: String, max: Int): List<JSONObject> {
        val seen = HashMap<String, Int>()
        val out = ArrayList<JSONObject>()
        for (x in array.asReversed()) {
            val k = str(x.opt(field))
            val n = seen[k] ?: 0
            if (n >= max) continue
            seen[k] = n + 1
            out.add(x)
        }
        return out.asReversed()
    }

    /**
     * On every read and write of the list: what waits for me is cleaned again and capped (entries stored before these
     * rules too): requests without a link of mine go, names and labels are cleaned, an access request shows what my
     * link says, links that ended are forgotten. The oldest go first.
     */
    fun tidy(list: JSONObject, now: Long = System.currentTimeMillis()): JSONObject {
        parts(list)
        fun set(part: String, entries: List<JSONObject>) = list.put(part, Json.array(entries))
        fun timeOrEmpty(v: Any?) = matching(v, TIME) ?: ""
        fun linkId(v: Any?) = LINK_ID.matches(str(v))
        // my links: open ones only (a used one went with its request)
        set("dli", newest(objects(list, "dli").filter { linkId(it.opt("id")) && open(it, now) }, DLI_MAX))
        set("pbi", newest(objects(list, "pbi").filter { linkId(it.opt("id")) && open(it, now) }, PBI_MAX))
        // share requests: one per sender, with the link they came through
        set("req", newest(perSender(objects(list, "req").filter { uuid(it.opt("r")) != null && HASH.matches(str(it.opt("inv"))) }.map { x ->
            val entry = JSONObject().put("r", uuid(x.opt("r"))).put("g", str(x.opt("g")).take(36)).put("n", name(x.opt("n")) ?: JSONObject.NULL)
                .put("c", timeOrEmpty(x.opt("c"))).put("inv", x.opt("inv"))
            shareBack(x.opt("sb"))?.let { entry.put("sb", it) }
            entry
        }, "r", 1), REQ_MAX))
        // phonebook requests: those that came through a link of mine (they name it; earlier ones do not)
        set("pbr", newest(perSender(objects(list, "pbr").filter { uuid(it.opt("r")) != null && uuid(it.opt("pb")) != null && linkId(it.opt("inv")) }.map { x ->
            JSONObject().put("pb", uuid(x.opt("pb"))).put("r", uuid(x.opt("r"))).put("nm", text(x.opt("nm"))).put("mail", mail(x.opt("mail")))
                .put("l", text(x.opt("l"))).put("inv", x.opt("inv")).put("c", timeOrEmpty(x.opt("c")))
        }, "r", PBR_PER_SENDER), PBR_MAX))
        set("pbx", perSender(objects(list, "pbx").filter {
            uuid(it.opt("r")) != null && uuid(it.opt("pb")) != null && uuid(it.opt("s")) != null && (it.opt("t") == "pb_left" || it.opt("t") == "pb_label")
        }.map { x ->
            JSONObject().put("pb", x.opt("pb")).put("r", x.opt("r")).put("t", x.opt("t")).put("s", x.opt("s")).put("l", text(x.opt("l")))
        }, "r", PBX_PER_SENDER).takeLast(PBX_MAX))
        // access requests: those that came through a link of mine (p and exp were copied from my record of it then)
        set("dlr", perSender(objects(list, "dlr").filter { uuid(it.opt("r")) != null && linkId(it.opt("inv")) }.map { x ->
            JSONObject().put("r", uuid(x.opt("r"))).put("nm", text(x.opt("nm"))).put("inv", x.opt("inv")).put("p", permissions(x.opt("p")))
                .put("exp", optionalTime(x.opt("exp"))).put("c", timeOrEmpty(x.opt("c")))
        }, "r", 1).takeLast(DLI_MAX))
        set("sbw", objects(list, "sbw").takeLast(SBW_MAX))
        return list
    }

    /**
     * The list must fit the server's limit: while its JSON text is over the budget, what others put there and I did
     * not decide on yet goes, oldest first (member requests to managers, phonebook requests, share requests). Returns
     * true if it fits now. size(list): the bytes of its JSON text.
     */
    fun fit(list: JSONObject, size: (JSONObject) -> Int = { it.toString().toByteArray(Charsets.UTF_8).size }, budget: Int = LIST_BUDGET): Boolean {
        for (part in listOf("pbx", "pbr", "req")) {
            while (size(list) > budget) {
                val entries = objects(list, part)
                if (entries.isEmpty()) break
                list.put(part, Json.array(if (part == "pbx") entries.drop(1) else newest(entries, entries.size - 1)))
            }
        }
        return size(list) <= budget
    }
}
