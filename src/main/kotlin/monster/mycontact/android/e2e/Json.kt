package monster.mycontact.android.e2e

import org.json.JSONArray
import org.json.JSONObject

/** JSON helpers for the e2e code, which works on org.json trees as the web works on plain objects. */
object Json {
    /**
     * How deep JSON that others wrote may nest (security review 2026-12-15, M1): Android's own org.json recurses per
     * level and ends in a StackOverflowError, which no `catch (e: Exception)` takes. Real data stays far below (the
     * list about 6, a view about 7 levels).
     */
    const val MAX_DEPTH = 16

    /** The longest text parsed at all (characters). */
    const val MAX_TEXT = 48 * 1024 * 1024

    /**
     * True if the text is plain JSON as every client writes it, nested at most max levels: checked without
     * recursion, before any parser sees it. Deliberately strict where the parsers are lenient, so that this count
     * and a parser's can never differ: strings only in double quotes and only where a value or key starts (Android
     * reads 'x', comments and literals like x"y too, each a way to hide brackets from a simpler count), outside
     * strings only JSON's punctuation, numbers and true, false and null (no bare words).
     */
    fun shallow(text: String, max: Int = MAX_DEPTH): Boolean {
        var depth = 0
        var last = ' ' // the last character outside strings that is not whitespace (' ': none yet; '"': a string)
        var i = 0
        val n = text.length
        var token = -1 // where the number or literal being read began
        while (i < n) {
            val ch = text[i]
            val bare = ch in '0'..'9' || ch in 'a'..'z' || ch == 'E' || ch == '+' || ch == '-' || ch == '.'
            if (!bare && token >= 0) {
                if (!LITERAL.matches(text.substring(token, i))) return false
                token = -1
            }
            when {
                ch == '"' -> {
                    if (last != ' ' && last != '{' && last != '[' && last != ',' && last != ':') return false
                    i++
                    while (true) {
                        if (i >= n) return false
                        val s = text[i]
                        if (s == '\\') i++ else if (s == '"') break
                        i++
                    }
                    last = '"'
                }
                ch == '{' || ch == '[' -> {
                    if (last != ' ' && last != '{' && last != '[' && last != ',' && last != ':') return false
                    if (++depth > max) return false
                    last = ch
                }
                ch == '}' || ch == ']' -> {
                    if (--depth < 0) return false
                    last = ch
                }
                ch == ',' || ch == ':' -> last = ch
                ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t' -> {}
                bare -> {
                    // a number or literal continues one or starts where a value starts
                    if (last == '"' || last == '}' || last == ']') return false
                    if (token < 0) {
                        if (last == 'x') return false // two in a row
                        token = i
                    } else if (i - token > 400) return false
                    last = 'x'
                }
                else -> return false
            }
            i++
        }
        if (token >= 0 && !LITERAL.matches(text.substring(token))) return false
        return depth == 0
    }

    /** A JSON number, true, false or null: no bare words (a parser might read them as strings or keys). */
    private val LITERAL = Regex("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?|true|false|null")

    private fun checked(text: String, max: Int): String {
        if (text.length > MAX_TEXT) throw org.json.JSONException("JSON too long")
        if (!shallow(text, max)) throw org.json.JSONException("JSON not plain or nested too deep")
        return text
    }

    /** Parses an object others may have written: refused (JSONException) unless [shallow]; never a StackOverflowError. */
    fun parse(text: String, max: Int = MAX_DEPTH): JSONObject = try {
        JSONObject(checked(text, max))
    } catch (e: StackOverflowError) {
        throw org.json.JSONException("JSON nested too deep")
    }

    fun parse(data: ByteArray, max: Int = MAX_DEPTH): JSONObject = parse(String(data, Charsets.UTF_8), max)

    /** As [parse], for an array. */
    fun parseArray(text: String, max: Int = MAX_DEPTH): JSONArray = try {
        JSONArray(checked(text, max))
    } catch (e: StackOverflowError) {
        throw org.json.JSONException("JSON nested too deep")
    }

    /**
     * Runs work on data of others so that an Error it can provoke (a stack overflow in a recursive walk, memory) is a
     * failure of that item like any exception, not the end of the thread (M1, M7).
     */
    inline fun <T> guarded(block: () -> T): T = try {
        block()
    } catch (e: StackOverflowError) {
        throw IllegalStateException("data nested too deep")
    } catch (e: OutOfMemoryError) {
        throw IllegalStateException("data too large")
    }

    fun copy(o: JSONObject): JSONObject = JSONObject(o.toString())

    fun copy(a: JSONArray): JSONArray = JSONArray(a.toString())

    /** A deep copy of a JSON value (objects and arrays; other values are immutable). */
    fun copyAny(v: Any): Any = when (v) {
        is JSONObject -> copy(v)
        is JSONArray -> copy(v)
        else -> v
    }

    fun objects(a: JSONArray?): List<JSONObject> = if (a == null) emptyList() else (0 until a.length()).mapNotNull { a.optJSONObject(it) }

    fun strings(a: JSONArray?): List<String> = if (a == null) emptyList() else (0 until a.length()).mapNotNull { a.opt(it) as? String }

    fun array(items: Collection<Any?>): JSONArray = JSONArray().also { a -> items.forEach { a.put(it) } }

    /** A string field, null when missing, JSON null or not a string (as JS `typeof x === 'string'`). */
    fun str(o: JSONObject?, key: String): String? = o?.opt(key) as? String

    fun blank(v: Any?): Boolean = v == null || v == JSONObject.NULL || v.toString().trim().isEmpty()

    /**
     * JSON with sorted keys at every level, written as JavaScript's JSON.stringify writes it: the same view gives the
     * same string on the web and here (an unchanged view is not written again, store.refreshViews).
     */
    fun canonical(value: Any?): String = StringBuilder().also { write(it, value) }.toString()

    private fun write(out: StringBuilder, value: Any?) {
        when (value) {
            null, JSONObject.NULL -> out.append("null")
            is JSONObject -> {
                out.append('{')
                var first = true
                for (k in value.keys().asSequence().sorted()) {
                    if (!first) out.append(',')
                    first = false
                    string(out, k)
                    out.append(':')
                    write(out, value.opt(k))
                }
                out.append('}')
            }
            is JSONArray -> {
                out.append('[')
                for (i in 0 until value.length()) {
                    if (i > 0) out.append(',')
                    write(out, value.opt(i))
                }
                out.append(']')
            }
            is String -> string(out, value)
            is Boolean -> out.append(value.toString())
            is Int, is Long, is Short, is Byte -> out.append(value.toString())
            is Number -> {
                val d = value.toDouble()
                if (d == Math.floor(d) && !d.isInfinite() && Math.abs(d) < 1e21) out.append(d.toLong().toString()) else out.append(d.toString())
            }
            else -> string(out, value.toString())
        }
    }

    private fun string(out: StringBuilder, s: String) {
        out.append('"')
        for (ch in s) {
            when (ch) {
                '"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '\b' -> out.append("\\b")
                '\u000C' -> out.append("\\f")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                else -> if (ch < ' ') out.append(String.format("\\u%04x", ch.code)) else out.append(ch)
            }
        }
        out.append('"')
    }
}
