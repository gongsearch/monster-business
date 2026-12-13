package monster.mycontact.android.e2e

import org.json.JSONArray
import org.json.JSONObject

/** JSON helpers for the e2e code, which works on org.json trees as the web works on plain objects. */
object Json {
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
