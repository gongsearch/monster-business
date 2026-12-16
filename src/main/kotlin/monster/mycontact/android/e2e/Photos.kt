package monster.mycontact.android.e2e

import monster.mycontact.crypto.Aead
import monster.mycontact.crypto.Tokens
import org.json.JSONObject
import java.util.UUID

/**
 * Photos (docs/e2e-spec.md §7.5), as the web's src/e2e/photos.js: each photo is sealed with its own random key and
 * stored under a random id (the id is the permission to fetch it); the reference {id, k, t} lives in the profile's
 * photo reference, in a group record (a group's own photo) and in the views. The screens load photos through the
 * old addresses (/api/photos/mine?group=…, /api/photos/contact?owner=…), answered here with the opened image.
 */
object Photos {
    private const val JPEG = "image/jpeg"
    const val MAX_BYTES = 2 * 1024 * 1024

    /** Fetches a sealed blob: GET /api/v2/photos/blob/{id} (set by Api; the tests set their own). */
    fun interface Blobs {
        fun get(id: String): ByteArray
    }

    private val opened = object : LinkedHashMap<String, ByteArray>(32, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, ByteArray>?) = size > 32
    }
    private var contactPhotosAt = 0L

    /**
     * An image as photos are stored (e2e-spec §7.5): at most 720×720, JPEG, no metadata; null if it does not decode
     * (the web's normalize). Set by the app (ui/PhotoNormalize.kt, Android's Bitmap); elsewhere (unit tests, the
     * company library) null.
     */
    @Volatile
    var normalizer: (ByteArray) -> ByteArray? = { null }

    fun normalize(data: ByteArray): ByteArray? = normalizer(data)

    /**
     * Draws an image anew, at most [side] pixels on its long side (JPEG, no metadata); null if it does not decode.
     * Set by the app; where there is none (unit tests, the proxy, which re-encodes on its own in OwnWrites) the
     * storing functions take the bytes as they come.
     */
    @Volatile
    var stripper: ((ByteArray, Int) -> ByteArray?)? = null

    /**
     * What the storing functions seal: the image without metadata, whoever the caller is (security review 2026-12-15,
     * W19: a camera file passed through would hand its GPS position to every recipient). Refused if it does not decode.
     */
    fun stripped(data: ByteArray, side: Int): ByteArray {
        val strip = stripper ?: return data
        return strip(data, side) ?: throw refuse(415, "unsupported_image")
    }

    /** Stores an image as a new photo; returns its reference. */
    fun storePhoto(c: Ctx, data: ByteArray, type: String = JPEG): JSONObject {
        val id = UUID.randomUUID().toString()
        val key = Aead.newKey()
        val sealed = Aead.seal(key, data, Tokens.photoAad(UUID.fromString(id)))
        val r = c.v2("photos/put", JSONObject().put("id", id).put("data", B64.enc(sealed)))
        if (r.optInt("rc", -1) != 0) throw refuse(409, "conflict")
        return JSONObject().put("id", id).put("k", B64.enc(key)).put("t", type)
    }

    fun deletePhoto(c: Ctx, ref: JSONObject?) {
        val id = Json.str(ref, "id") ?: return
        runCatching { c.v2("photos/delete", JSONObject().put("id", id)) }
    }

    private fun inheriting(groups: List<Group>) = groups.filter { it.record.optString("pm").let { pm -> pm.isEmpty() || pm == "inherit" } }

    /** The upload of the photo editor: without a group the account's photo. */
    fun upload(c: Ctx, data: ByteArray, mimeType: String, groupId: String?): JSONObject {
        if (data.size > MAX_BYTES) throw refuse(415, "unsupported_image")
        val drawn = stripper != null
        @Suppress("NAME_SHADOWING") val data = stripped(data, 1440)
        if (data.size > MAX_BYTES) throw refuse(415, "unsupported_image")
        val type = if (!drawn && mimeType == "image/png") "image/png" else JPEG
        val groups = Store.loadGroups(c)
        val state = Store.loadProfile(c)
        if (groupId.isNullOrEmpty()) {
            val old = state.photo
            val ref = storePhoto(c, data, type)
            Store.storeProfile(c, state.profile, ref, state.version)
            Store.refreshViews(c, state.profile, ref, inheriting(groups))
            deletePhoto(c, old)
        } else {
            val group = groups.firstOrNull { it.record.optString("u") == groupId } ?: throw refuse(404, "group_not_found")
            val old = group.record.optJSONObject("ph")
            group.record.put("ph", storePhoto(c, data, type)).put("pm", "own")
            Store.storeGroup(c, group)
            Store.refreshViews(c, state.profile, state.photo, listOf(group))
            deletePhoto(c, old)
        }
        return JSONObject().put("ok", true)
    }

    fun remove(c: Ctx, body: JSONObject): JSONObject {
        val groups = Store.loadGroups(c)
        val state = Store.loadProfile(c)
        val groupId = Json.str(body, "group")?.ifEmpty { null }
        if (groupId == null) {
            val old = state.photo ?: throw refuse(404, "no_photo")
            Store.storeProfile(c, state.profile, null, state.version)
            Store.refreshViews(c, state.profile, null, inheriting(groups))
            deletePhoto(c, old)
        } else {
            val group = groups.firstOrNull { it.record.optString("u") == groupId } ?: throw refuse(404, "group_not_found")
            val old = group.record.optJSONObject("ph") ?: throw refuse(404, "no_photo")
            group.record.remove("ph")
            if (group.record.optString("pm") == "own") group.record.put("pm", "inherit")
            Store.storeGroup(c, group)
            Store.refreshViews(c, state.profile, state.photo, listOf(group))
            deletePhoto(c, old)
        }
        return JSONObject().put("ok", true)
    }

    fun setMode(c: Ctx, body: JSONObject): JSONObject {
        val mode = Json.str(body, "mode")
        if (mode !in listOf("inherit", "own", "none")) throw refuse(400, "invalid_mode")
        val group = Store.loadGroups(c).firstOrNull { it.record.optString("u") == Json.str(body, "group") } ?: throw refuse(404, "group_not_found")
        if (mode == "own" && group.record.optJSONObject("ph") == null) throw refuse(409, "no_photo")
        if (mode != group.record.optString("pm").ifEmpty { "inherit" }) {
            group.record.put("pm", mode)
            Store.storeGroup(c, group)
            val state = Store.loadProfile(c)
            Store.refreshViews(c, state.profile, state.photo, listOf(group))
        }
        return JSONObject().put("ok", true)
    }

    private val UUID_FORM = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

    /** A photo's image bytes, or null if the reference names none. */
    fun image(ref: JSONObject?, blobs: Blobs): ByteArray? {
        // a reference from someone else's contact: the id goes into an address, so only a UUID (security review #20)
        val id = Json.str(ref, "id")?.takeIf { UUID_FORM.matches(it) }?.lowercase() ?: return null
        val k = Json.str(ref, "k") ?: return null
        synchronized(opened) { opened[id] }?.let { return it }
        val image = Aead.open(B64.dec(k), blobs.get(id), Tokens.photoAad(UUID.fromString(id)))
        synchronized(opened) { opened[id] = image }
        return image
    }

    /** True for the old photo addresses answered here. */
    fun handles(path: String) = path.startsWith("/api/photos/mine") || path.startsWith("/api/photos/contact") || path.startsWith(REF)

    /** In-app address of a photo reference (an own contact's photo, e2e-spec §7.6); answered here, never sent anywhere. */
    private const val REF = "/api/photos/ref"

    fun refAddress(ref: JSONObject?): String? {
        val id = Json.str(ref, "id") ?: return null
        val k = Json.str(ref, "k") ?: return null
        fun enc(s: String) = java.net.URLEncoder.encode(s, "UTF-8")
        return "$REF?id=${enc(id)}&k=${enc(k)}"
    }

    /** The image behind one of the old photo addresses; ApiException(404, "no_photo") as the server answered. */
    fun address(c: Ctx, path: String, blobs: Blobs): ByteArray {
        val uri = java.net.URI("https://x$path")
        val query = (uri.rawQuery ?: "").split('&').filter { it.contains('=') }
            .associate { java.net.URLDecoder.decode(it.substringBefore('='), "UTF-8") to java.net.URLDecoder.decode(it.substringAfter('='), "UTF-8") }
        val ref: JSONObject? = when (uri.path) {
            "/api/photos/mine" -> {
                val state = Store.loadProfile(c)
                val groupId = query["group"]
                if (groupId.isNullOrEmpty()) state.photo
                else Store.loadGroups(c).firstOrNull { it.record.optString("u") == groupId }?.let { Store.effectivePhoto(it.record, state.photo) }
            }
            "/api/photos/contact" -> {
                val owner = query["owner"] ?: ""
                if (!Sharing.contactPhotos.containsKey(owner) || System.currentTimeMillis() - contactPhotosAt > 60_000) {
                    Sharing.listConnections(c)
                    contactPhotosAt = System.currentTimeMillis()
                }
                Sharing.contactPhotos[owner]
            }
            REF -> JSONObject().put("id", query["id"] ?: "").put("k", query["k"] ?: "")
            else -> null
        }
        return image(ref, blobs) ?: throw refuse(404, "no_photo")
    }
}
