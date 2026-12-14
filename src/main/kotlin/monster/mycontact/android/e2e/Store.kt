package monster.mycontact.android.e2e

import monster.mycontact.android.api.ApiException
import monster.mycontact.crypto.AccountKeys
import monster.mycontact.crypto.Aead
import monster.mycontact.crypto.Tokens
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * What the e2e code works with: the server (t) and the keys of the account it works on (while acting: the managed
 * account's; own: the user's own keys). One per call of a route.
 */
/** Files to and from the server as bytes (the backup copy, §11.3). */
interface FileTransport {
    fun put(path: String, data: ByteArray): JSONObject
    fun get(path: String): ByteArray
}

class Ctx(
    val t: Transport, val keys: Keys, val own: Keys = keys, val acting: JSONObject? = null, val blobs: Photos.Blobs? = null,
    val files: FileTransport? = null,
    /** GETs of public JSON (company statements, data requests, §7.14). */
    val fetch: ((String) -> ByteArray)? = null,
) {
    val userId: String get() = keys.userId

    fun v2(path: String, body: JSONObject = JSONObject()): JSONObject = t.post("/api/v2/$path", body)

    /** The same, on the user's own account while acting (routes of the delegate's own account). */
    var ownTransport: Transport? = null
}

/** An error the screens show like the server's: ApiException(status, error). */
fun refuse(status: Int, error: String? = null): ApiException = ApiException(status, error)

/** A group record as stored ({u, n, p, k, kv, d, pm, ph, t, pub, pl, rk, …}; npb, a leftover of the owner's phonebook switch removed 2026-12-10, is ignored) and its version. */
class Group(var record: JSONObject, var version: Long)

/**
 * The account's own data (docs/e2e-spec.md §3.4, §7.1), as the web's src/e2e/store.js: profile, photo reference and
 * group records sealed with keys derived from AK; each group's view sealed with the group key. The server keeps the
 * blobs with compare-and-set versions.
 */
object Store {
    const val DEFAULT_GROUP_NAME = "Default"
    const val MAX_GROUP_NAME = 64
    private const val CHANGED = 5

    /** Hooks run after views changed (sharing: tell the members). */
    val viewListeners = mutableListOf<(Ctx, List<Group>) -> Unit>()

    private fun sealJson(c: Ctx, purpose: String, value: Any, aad: ByteArray): String {
        val key = AccountKeys.derive(c.keys.accountKey, purpose)
        val text = if (value is String) value else value.toString()
        return B64.enc(Aead.seal(key, text.toByteArray(Charsets.UTF_8), aad))
    }

    private fun openJson(c: Ctx, purpose: String, sealed: String, aad: ByteArray): JSONObject {
        val key = AccountKeys.derive(c.keys.accountKey, purpose)
        return JSONObject(String(Aead.open(key, B64.dec(sealed), aad), Charsets.UTF_8))
    }

    // ------------------------------------------------------------------ profile

    class Profile(val profile: JSONObject, val photo: JSONObject?, val version: Long)

    fun loadProfile(c: Ctx): Profile {
        val r = c.v2("account/data")
        val profile = Json.str(r, "data")?.let { openJson(c, "profile", it, Tokens.profileAad(c.userId)) } ?: JSONObject().put("n", JSONObject())
        val photo = Json.str(r, "photo")?.let { openJson(c, "profile", it, Tokens.photoRefAad(c.userId)) }
        return Profile(Contact.withLists(profile), photo, r.optLong("version", 0))
    }

    /** Stores the profile (and photo reference); a write that lost against another device's is retried (the newer wins). */
    fun storeProfile(c: Ctx, profile: JSONObject, photo: JSONObject?, version: Long): Long {
        val data = sealJson(c, "profile", Contact.withLists(profile), Tokens.profileAad(c.userId))
        val sealedPhoto = photo?.let { sealJson(c, "profile", it, Tokens.photoRefAad(c.userId)) }
        var v = version
        repeat(3) {
            val r = c.v2("account/data/save", JSONObject().put("data", data).put("photo", sealedPhoto ?: JSONObject.NULL).put("version", v))
            val rc = r.optInt("rc", -1)
            if (rc == 0) return r.optLong("version")
            if (rc != CHANGED) throw refuse(409, "conflict")
            v = r.optLong("version")
        }
        throw refuse(409, "conflict")
    }

    // ------------------------------------------------------------------ groups

    fun loadGroups(c: Ctx): MutableList<Group> =
        Json.objects(c.v2("groups/list").optJSONArray("groups")).map { g ->
            Group(openJson(c, "groups", g.getString("record"), Tokens.groupAad(c.userId, g.getString("id"))), g.optLong("version"))
        }.toMutableList()

    fun storeGroup(c: Ctx, group: Group): Group {
        val record = sealJson(c, "groups", group.record, Tokens.groupAad(c.userId, group.record.getString("u")))
        val r = c.v2("groups/save", JSONObject().put("id", group.record.getString("u")).put("record", record).put("version", group.version))
        if (r.optInt("rc", -1) != 0) throw refuse(409, "conflict")
        group.version = r.optLong("version")
        return group
    }

    /** A new group with its own view (an empty one until refreshViews renders it); id: a fixed one (the default group). */
    fun createGroup(c: Ctx, name: String, isDefault: Boolean = false, id: String? = null): Group {
        var viewId: String? = null
        for (attempt in 0 until 3) {
            val id = UUID.randomUUID().toString()
            if (c.v2("views/create", JSONObject().put("id", id).put("keyVersion", 1)).optInt("rc", -1) == 0) {
                viewId = id
                break
            }
        }
        if (viewId == null) throw refuse(500)
        // rk: the key was made by a client (keys from before the conversion get replaced, Upkeep)
        val record = JSONObject().put("u", id ?: UUID.randomUUID().toString()).put("n", name).put("p", viewId)
            .put("k", B64.enc(Aead.newKey())).put("kv", 1).put("d", isDefault).put("pm", "inherit").put("rk", 1)
        return try {
            storeGroup(c, Group(record, 0))
        } catch (e: Exception) {
            c.v2("views/delete", JSONObject().put("id", viewId))
            throw e
        }
    }

    /**
     * The default group's id (§4.2): a UUID (version 8, RFC 9562 variant) from the first 16 bytes of
     * SHA-256("monster-default-group:" + user id), as the web's src/e2e/defaultgroup.js (dev/default-group-vectors.json).
     * Two devices that make the default group at the same time write the same row: the second insert loses.
     */
    fun defaultGroupId(userId: String): String {
        val b = java.security.MessageDigest.getInstance("SHA-256")
            .digest(("monster-default-group:" + userId.lowercase()).toByteArray(Charsets.UTF_8)).copyOf(16)
        b[6] = ((b[6].toInt() and 0x0f) or 0x80).toByte()
        b[8] = ((b[8].toInt() and 0x3f) or 0x80).toByte()
        val h = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        return "${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}-${h.substring(16, 20)}-${h.substring(20)}"
    }

    /**
     * Of several groups marked default, the one that keeps the mark: the one with the derived id, else the one with
     * the most members (connection list out[].g), on a tie the smallest id.
     */
    fun keepDefault(defaults: List<Group>, derivedId: String, out: List<JSONObject>): Group? {
        defaults.firstOrNull { it.record.optString("u") == derivedId }?.let { return it }
        val members = { g: Group -> out.count { it.optString("g") == g.record.optString("u") } }
        return defaults.sortedWith(compareByDescending<Group> { members(it) }.thenBy { it.record.optString("u") }).firstOrNull()
    }

    /**
     * The default group, made at the first use of an account (§4.2: the client creates it, with the id derived from
     * the user id). If another device made it at the same time, its insert won: this one's view is gone again
     * (createGroup), the groups are loaded anew (groups gets the current list) and theirs is returned.
     */
    fun ensureDefaultGroup(c: Ctx, groups: MutableList<Group>, state: Profile? = null): Group {
        groups.firstOrNull { it.record.optBoolean("d") }?.let { return it }
        val id = defaultGroupId(c.userId)
        val group = try {
            createGroup(c, DEFAULT_GROUP_NAME, true, id).also { groups.add(it) }
        } catch (e: ApiException) {
            if (e.status != 409) throw e
            groups.clear()
            groups.addAll(loadGroups(c))
            groups.firstOrNull { it.record.optBoolean("d") } ?: run {
                // the derived id is taken by a group without the mark (not made by this code): it becomes the default
                val g = groups.firstOrNull { it.record.optString("u") == id } ?: throw e
                g.record.put("d", true)
                storeGroup(c, g)
            }
        }
        val s = state ?: loadProfile(c)
        refreshViews(c, s.profile, s.photo, listOf(group)) // theirs too: unchanged if they rendered it already
        return group
    }

    fun cleanGroupName(name: Any?): String? {
        val cleaned = Contact.cleanText(name)
        return if (cleaned.isNullOrEmpty() || cleaned.length > MAX_GROUP_NAME) null else cleaned
    }

    /** A group as the old routes showed it: without the secret fields (view id, key, key version, photo). */
    fun apiGroup(record: JSONObject): JSONObject = Json.copy(record).also { o -> listOf("p", "k", "kv", "i", "ph", "rk").forEach { o.remove(it) } }

    /** Default group first, then by name. */
    fun sortedForDisplay(groups: List<Group>): List<Group> {
        val collator = java.text.Collator.getInstance().apply { strength = java.text.Collator.SECONDARY }
        return groups.sortedWith(compareByDescending<Group> { it.record.optBoolean("d") }.thenComparator { a, b ->
            collator.compare(a.record.optString("n"), b.record.optString("n"))
        })
    }

    // ------------------------------------------------------------------ views

    /** The photo a group's members see: its own, the account's, or none (a group answering a data request: none, B4). */
    fun effectivePhoto(record: JSONObject, globalPhoto: JSONObject?): JSONObject? = if (record.has("br")) null else when (record.optString("pm")) {
        "own" -> record.optJSONObject("ph")
        "none" -> null
        else -> globalPhoto
    }

    /** Renders the views of the given groups and writes those that changed; returns those (their members are told). */
    fun refreshViews(c: Ctx, profile: JSONObject, globalPhoto: JSONObject?, groups: List<Group>): List<Group> {
        val changed = ArrayList<Group>()
        for (group in groups) {
            val r = group.record
            val key = B64.dec(r.getString("k"))
            val kv = r.optInt("kv", 1)
            val viewId = r.getString("p")
            val view = renderGroupView(c, profile, group, globalPhoto)
            val aad = Tokens.viewAad(UUID.fromString(viewId), kv)
            var attempt = 1
            while (true) {
                val current = c.v2("views/get", JSONObject().put("id", viewId))
                val data = Json.str(current, "data")
                if (data != null && current.optInt("keyVersion") == kv) {
                    val same = try {
                        String(Aead.open(key, B64.dec(data), aad), Charsets.UTF_8) == view
                    } catch (e: Exception) {
                        false // not readable with this key: rewrite it
                    }
                    if (same) break
                }
                val sealed = B64.enc(Aead.seal(key, view.toByteArray(Charsets.UTF_8), aad))
                val w = c.v2("views/put", JSONObject().put("id", viewId).put("keyVersion", kv).put("version", current.optLong("version", 0)).put("data", sealed))
                if (w.optInt("rc", -1) == 0) {
                    changed.add(group)
                    break
                }
                if (attempt++ == 3) throw refuse(409, "conflict")
            }
        }
        if (changed.isNotEmpty()) for (listener in viewListeners) listener(c, changed)
        return changed
    }

    /**
     * A public page's own addresses (individual mail addresses, docs/alias-mail-draft.md §3): the group's view carries
     * them directly (r = "page:<id>", no prefix); alg and alp are written on the record the first time. null: not a
     * page, or nothing aliased in it.
     */
    fun pageAliases(c: Ctx, profile: JSONObject, group: Group): Map<String, JSONObject>? {
        val r = group.record
        if (Json.str(r, "pub") == null) return null
        val plan = Alias.plan(c, profile)
        if (plan.visible(r.getString("u")).isEmpty()) return null
        if (!r.has("alg")) {
            r.put("alg", 0).put("alp", "") // a page has no recipient's name (the group's name stays the owner's)
            storeGroup(c, group)
        }
        return plan.page(r)
    }

    /** The view a group sees (with the request scope and a page's own addresses). */
    fun renderGroupView(c: Ctx, profile: JSONObject, group: Group, globalPhoto: JSONObject?): String {
        val r = group.record
        return Contact.renderView(profile, r.getString("u"), effectivePhoto(r, globalPhoto), nameAllowed(r), pageAliases(c, profile, group))
    }

    /**
     * The name parts a group may show: all (null) for an ordinary group; for one answering a company's data request
     * (br) only the parts of the name types chosen for it (bn; none if not recorded), security review B4.
     */
    fun nameAllowed(record: JSONObject): Set<String>? {
        if (!record.has("br")) return null
        return Json.strings(record.optJSONArray("bn") ?: JSONArray()).filter { it in Contact.NAME_TYPES }.flatMap { Contact.nameParts(it) }.toSet()
    }

    fun deleteView(c: Ctx, viewId: String) {
        c.v2("views/delete", JSONObject().put("id", viewId))
    }

    fun deleteGroupRecord(c: Ctx, groupId: String) {
        c.v2("groups/delete", JSONObject().put("id", groupId))
    }

    fun ids(groups: List<Group>): List<String> = groups.map { it.record.getString("u") }
}
