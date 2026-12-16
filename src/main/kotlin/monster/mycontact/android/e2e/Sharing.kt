package monster.mycontact.android.e2e

import monster.mycontact.android.api.ApiException
import monster.mycontact.crypto.Aead
import monster.mycontact.crypto.Box
import monster.mycontact.crypto.Identity
import monster.mycontact.crypto.Tokens
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.util.UUID

/**
 * Sharing between accounts (docs/e2e-spec.md §7.3, §7.7), as the web's src/e2e/sharing.js: invites, accepting,
 * approving, moving, removing, leaving and re-keying a group. A mailbox holds a group key for one recipient, in a box
 * to that recipient signed by whoever wrote it; the server only stores boxes. Answers as the old routes did.
 */
object Sharing {
    const val SINGLE = "single"
    const val REUSABLE = "reusable"
    const val MAX_DAYS = 3650
    const val INVITE_URL = "https://mycontact.monster/add#"
    private const val NEVER = "9999-12-31T23:59:59Z"
    private const val TAG = "e2e.Sharing"

    /** Contact photos seen while listing connections (owner → photo reference), for the photos code. */
    var contactPhotos: Map<String, JSONObject> = emptyMap()

    private fun now() = Instant.now().toString()
    private fun s(v: Any?): String = if (v == null || v == JSONObject.NULL) "" else v.toString()
    private fun orNull(v: Any?): Any = if (v == null) JSONObject.NULL else v
    private fun nameOf(v: Any?): Any = if (v == null || v == JSONObject.NULL) JSONObject.NULL else v

    fun myName(c: Ctx): JSONObject = Store.loadProfile(c).profile.optJSONObject("n") ?: JSONObject()

    /** What a mailbox or an invite carries: the group key and where its view is. */
    private fun payload(record: JSONObject) =
        JSONObject().put("k", record.getString("k")).put("kv", record.optInt("kv", 1)).put("p", record.getString("p")).put("g", record.getString("u"))

    /**
     * The key a recipient's mailbox holds: the group's, with the recipient's own mail addresses (pa, individual
     * addresses, docs/alias-mail-draft.md §3). plan.store(list) records it on the list entry afterwards.
     */
    private fun keyFor(plan: Alias.Plan, record: JSONObject, entry: JSONObject, mailbox: String): JSONObject {
        val key = payload(record)
        plan.pa(entry, record.getString("u"), mailbox)?.let { key.put("pa", it) }
        return key
    }

    private fun viewVersion(c: Ctx, viewId: String): Long =
        c.v2("views/read", JSONObject().put("ids", JSONArray().put(viewId))).optJSONObject("views")?.optJSONObject(viewId)?.optLong("version", 0) ?: 0

    /**
     * A mailbox with a group key for a recipient (signed by me; to myself for what I receive). [other] is the other
     * person of the connection: only the two of us may rewrap or revoke it (security review #28).
     */
    private fun createMailbox(c: Ctx, other: String, recipient: Identity.PublicBundle, key: JSONObject, mailbox: String = UUID.randomUUID().toString()): String {
        val wrapped = Box.sealSigned(c.keys.identity, recipient, "mailbox:$mailbox", Lists.json(key))
        val r = c.v2("mailboxes/create", JSONObject().put("id", mailbox).put("with", other).put("wrappedKey", B64.enc(wrapped))
            .put("keyVersion", key.optInt("kv", 1)).put("viewVersion", viewVersion(c, key.getString("p"))))
        if (r.optInt("rc", -1) != 0) throw refuse(409, "conflict")
        return mailbox
    }

    internal fun rewrap(c: Ctx, other: String, mailbox: String, recipient: Identity.PublicBundle, key: JSONObject): JSONObject {
        val wrapped = Box.sealSigned(c.keys.identity, recipient, "mailbox:$mailbox", Lists.json(key))
        return c.v2("mailboxes/rewrap", JSONObject().put("id", mailbox).put("with", other).put("wrappedKey", B64.enc(wrapped))
            .put("keyVersion", key.optInt("kv", 1)).put("viewVersion", viewVersion(c, key.getString("p"))))
    }

    /** Pushes to the recipients of these mailboxes; entries carry m (mailbox) and r (recipient). */
    internal fun notify(c: Ctx, record: JSONObject, entries: List<JSONObject>) {
        if (entries.isEmpty()) return
        c.v2("views/notify", JSONObject().put("id", record.getString("p"))
            .put("mailboxes", Json.array(entries.map { s(it.opt("m")) })).put("recipients", Json.array(entries.map { s(it.opt("r")) })))
    }

    /** An entry of a sharing log: in my log, or about me in someone else's; the name boxed to the log's owner. */
    private fun consent(c: Ctx, list: JSONObject, logOwner: String, counterpart: String, action: String, group: String?, name: Any?) {
        val to = if (logOwner == c.userId) c.keys.identity.bundle() else Lists.bundleOf(c, list, logOwner)
        val sealed = Box.seal(to, "consent:$logOwner", Lists.json(JSONObject().put("n", orNull(name))))
        val body = JSONObject().put("user", logOwner).put("counterpart", counterpart).put("action", action).put("name", B64.enc(sealed))
        if (group != null) body.put("group", group)
        c.v2("consent/add", body)
    }

    /** An entry about me in someone else's sharing log (a company confirming a removal notice: notice_seen, §7.14). */
    fun noteFor(c: Ctx, logOwner: String, action: String, name: Any?) {
        consent(c, Lists.load(c), logOwner, c.userId, action, null, name)
    }

    /** An entry in my own sharing log (a key change, §9 and §7.11). */
    fun note(c: Ctx, counterpart: String, action: String, name: Any?) {
        consent(c, Lists.load(c), c.userId, counterpart, action, null, name)
    }

    private fun outgoing(list: JSONObject, recipient: String?) = Lists.find(list, "out", "r", recipient)
    private fun incoming(list: JSONObject, owner: String?) = Lists.find(list, "in", "o", owner)

    // ------------------------------------------------------------------ invites

    private fun sealedInvite(token: String, content: JSONObject): String =
        B64.enc(Aead.seal(Tokens.inviteKey(token), Lists.json(content), Tokens.inviteAad(token)))

    private fun inviteContent(record: JSONObject, approval: Boolean) = if (approval) JSONObject().put("g", record.getString("u")) else payload(record)

    private fun inviteView(c: Ctx, entry: JSONObject): JSONObject {
        val link = entry.getString("tk") + "." + Lists.myFingerprint(c)
        return JSONObject().put("id", entry.get("id")).put("token", link).put("url", INVITE_URL + link).put("group", entry.opt("g"))
            .put("kind", entry.opt("kind")).put("approval", entry.optBoolean("a")).put("created", entry.opt("c")).put("expires", entry.opt("e"))
            .put("never", entry.opt("e") == NEVER).put("quick", entry.optBoolean("q"))
    }

    private fun preview(c: Ctx, token: String) =
        B64.enc(Aead.seal(Tokens.invitePreviewKey(token), Lists.json(JSONObject().put("n", myName(c))), Tokens.inviteAad(token)))

    fun createInvite(c: Ctx, body: JSONObject): JSONObject {
        val group = Store.loadGroups(c).firstOrNull { it.record.optString("u") == Json.str(body, "group") } ?: throw refuse(404, "group_not_found")
        if (group.record.optBoolean("t")) throw refuse(409, "team_group")
        val kind = Json.str(body, "kind")?.ifEmpty { null } ?: SINGLE
        if (kind != SINGLE && kind != REUSABLE) throw refuse(400, "invalid_kind")
        val approval = kind == REUSABLE && body.opt("approval") != false
        val rawDays = body.opt("days")
        val days: Int = if (rawDays == null || rawDays == JSONObject.NULL) -1 else (rawDays as? Number)?.let { n ->
            if (n.toDouble() == Math.floor(n.toDouble())) n.toInt() else Int.MIN_VALUE
        } ?: Int.MIN_VALUE
        if (kind == REUSABLE && !(days >= -1 && days <= MAX_DAYS)) throw refuse(400, "invalid_days")
        val token = Tokens.newToken()
        val tokenHash = Tokens.inviteHash(token)
        val r = c.v2("invites/create", JSONObject().put("tokenHash", tokenHash).put("group", group.record.getString("u")).put("kind", kind)
            .put("approval", approval).put("days", if (kind == REUSABLE) days else -1).put("preview", preview(c, token))
            .put("groupKey", sealedInvite(token, inviteContent(group.record, approval))))
        if (r.optInt("rc", -1) != 0) throw refuse(409, "conflict")
        val entry = JSONObject().put("id", tokenHash).put("tk", token).put("g", group.record.getString("u")).put("kind", kind).put("a", approval)
            .put("c", now()).put("e", r.opt("expires")).put("e2e", true)
        Lists.update(c) { list -> if (Lists.find(list, "inv", "id", tokenHash) == null) list.getJSONArray("inv").put(entry) }
        return inviteView(c, entry)
    }

    /**
     * The code to connect in person (start screen, the web's start page): one single-use invite per group, marked (q)
     * in the encrypted list, so every device of the account shows the same one, and a new one everywhere once it is
     * used. handedOut: the id of the one just shared: it stays open for whoever got it, but is no longer the shown
     * one. Two devices making one at the same moment: the one marked first stays, the other is revoked (sharing.js
     * alike).
     */
    fun quickInvite(c: Ctx, body: JSONObject): JSONObject {
        val shown = quickNow(c, body)
        // handed out: the own other devices and tabs look again, so none keeps showing it
        if (Json.str(body, "handedOut") != null) runCatching { c.v2("self/notify", JSONObject()) }
        return shown
    }

    private fun quickNow(c: Ctx, body: JSONObject): JSONObject {
        val group = Json.str(body, "group")
        val handedOut = Json.str(body, "handedOut")
        val t = System.currentTimeMillis()
        fun marked(list: JSONObject) = Lists.arr(list, "inv").filter {
            it.optBoolean("q") && s(it.opt("g")) == group && it.optString("kind") == SINGLE &&
                runCatching { Instant.parse(it.getString("e")).toEpochMilli() > t }.getOrDefault(false)
        }.sortedWith(compareBy<JSONObject>({ s(it.opt("c")) }, { s(it.opt("id")) }))
        fun settle(list: JSONObject): JSONObject? {
            // the one shown: the oldest marked one that was not handed out; the others are no longer marked
            val keep = marked(list).firstOrNull { s(it.opt("id")) != handedOut }
            for (e in Lists.arr(list, "inv")) if (e.optBoolean("q") && s(e.opt("g")) == group && s(e.opt("id")) != s(keep?.opt("id"))) e.remove("q")
            return keep
        }
        val list = Lists.load(c)
        var shown = marked(list).firstOrNull { s(it.opt("id")) != handedOut }
        if (shown != null && marked(list).size == 1) return inviteView(c, shown)
        if (marked(list).isNotEmpty()) {
            Lists.update(c) { l -> shown = settle(l) }
            shown?.let { return inviteView(c, it) }
        }
        val made = createInvite(c, JSONObject().put("group", group).put("kind", SINGLE))
        val madeId = s(made.opt("id"))
        Lists.update(c) { l ->
            // the first one marked wins: a code another device marked meanwhile stays (it may be on its screen already)
            val e = Lists.find(l, "inv", "id", madeId)
            if (e != null && marked(l).none { s(it.opt("id")) != handedOut && s(it.opt("id")) != madeId }) e.put("q", true)
            shown = settle(l)
        }
        if (shown != null && s(shown!!.opt("id")) != madeId) {
            // another device was quicker: its code is the one; this one goes
            runCatching { revokeInvite(c, JSONObject().put("id", madeId)) }
        }
        return inviteView(c, shown ?: Lists.find(Lists.load(c), "inv", "id", madeId) ?: throw refuse(409, "conflict"))
    }

    /** An invite from before the conversion, made anew with the same token (the link keeps working). */
    fun recreateInvite(c: Ctx, entry: JSONObject, record: JSONObject, days: Int): JSONObject {
        val token = entry.getString("tk")
        val approval = entry.optBoolean("a")
        val r = c.v2("invites/create", JSONObject().put("tokenHash", entry.get("id")).put("group", record.getString("u")).put("kind", entry.opt("kind"))
            .put("approval", approval).put("days", days).put("until", entry.opt("e")).put("preview", preview(c, token)).put("groupKey", sealedInvite(token, inviteContent(record, approval))))
        if (r.optInt("rc", -1) != 0) throw refuse(409, "conflict")
        return r
    }

    fun listInvites(c: Ctx): JSONObject {
        val list = Lists.load(c)
        val t = System.currentTimeMillis()
        val open = Lists.arr(list, "inv").filter { runCatching { Instant.parse(it.getString("e")).toEpochMilli() > t }.getOrDefault(false) }
        return JSONObject().put("invites", Json.array(open.map { inviteView(c, it) }))
    }

    fun revokeInvite(c: Ctx, body: JSONObject): JSONObject {
        val id = Json.str(body, "id")
        var found = false
        Lists.update(c) { list -> found = Lists.remove(list, "inv", "id", id) }
        if (id != null && Regex("^[0-9a-f]{64}$").matches(id)) c.v2("invites/delete", JSONObject().put("tokenHash", id))
        if (!found) throw refuse(404, "invite_not_found")
        return JSONObject().put("ok", true)
    }

    private class Link(val token: String, val fp: String?)

    /**
     * A link's "token.fingerprint": the fingerprint is required (security review 2026-12-09), except for bare tokens
     * from public pages and the team's invite, whose owner key the server names anyway (trust on first use; the
     * team's key is pinned in the build).
     */
    private fun parseLink(text: Any?, bare: Boolean): Link {
        val parts = s(text).trim().split('.')
        val token = parts[0]
        if (!Regex("^[A-Za-z0-9_-]{20,}$").matches(token)) throw refuse(404, "invite_invalid")
        val fp = parts.getOrNull(1)?.ifEmpty { null }
        if (fp == null && !bare) throw refuse(404, "invite_invalid")
        return Link(token, fp)
    }

    /**
     * The inviter's name of a link, for someone not signed in yet (invites/peek, no account): opened with the link's
     * key, the server never sees it. ApiException 404 "invite_invalid" when the invite is used, revoked or expired.
     * The full checks run when it is accepted.
     */
    fun peekInvite(api: Transport, link: String): JSONObject? {
        val bare = link.startsWith("pub:")
        val token = parseLink(link.removePrefix("pub:"), bare).token
        val invite = try {
            api.post("/api/v2/invites/peek", JSONObject().put("tokenHash", Tokens.inviteHash(token)))
        } catch (e: ApiException) {
            if (e.status == 429 || e.status >= 500) throw e
            throw refuse(404, "invite_invalid")
        }
        val preview = Lists.parse(Aead.open(Tokens.invitePreviewKey(token), B64.dec(invite.getString("preview")), Tokens.inviteAad(token)))
        return InboxRules.name(preview.opt("n")) // the inviter's own word: cleaned before it is shown
    }

    private class OpenInvite(val tokenHash: String, val invite: JSONObject, val preview: JSONObject, val content: JSONObject, val own: Boolean)

    /** The invite behind a link, opened; checks the owner's key against the link's fingerprint. */
    private fun openInvite(c: Ctx, list: JSONObject, link: Any?, bare: Boolean = false): OpenInvite {
        val (token, fp) = parseLink(link, bare).let { it.token to it.fp }
        val tokenHash = Tokens.inviteHash(token)
        val invite = try {
            c.v2("invites/get", JSONObject().put("tokenHash", tokenHash))
        } catch (e: ApiException) {
            if (e.status == 409) throw refuse(409, "not_upgraded")
            throw refuse(404, "invite_invalid")
        }
        val aad = Tokens.inviteAad(token)
        val preview = Lists.parse(Aead.open(Tokens.invitePreviewKey(token), B64.dec(invite.getString("preview")), aad))
        val content = Lists.parse(Aead.open(Tokens.inviteKey(token), B64.dec(invite.getString("groupKey")), aad))
        val owner = invite.getString("owner")
        val own = owner == c.userId
        if (!own) {
            val b = Lists.bundles(c, list, listOf(owner))[owner] ?: throw refuse(409, "not_upgraded")
            if (fp != null && b.fp != fp) throw refuse(409, "key_mismatch")
            if (b.changed) throw refuse(409, "key_changed")
        }
        return OpenInvite(tokenHash, invite, preview, content, own)
    }

    fun inviteInfo(c: Ctx, body: JSONObject): JSONObject {
        val list = Lists.load(c)
        val o = openInvite(c, list, body.opt("token"), body.optBoolean("bare"))
        val owner = o.invite.getString("owner")
        return JSONObject().put("owner", owner).put("name", nameOf(InboxRules.name(o.preview.opt("n")))).put("photo", false).put("kind", o.invite.opt("kind"))
            .put("approval", o.invite.optBoolean("approval")).put("own", o.own).put("connected", incoming(list, owner) != null)
            .put("pending", Lists.find(list, "sent", "o", owner) != null)
    }

    fun acceptInvite(c: Ctx, body: JSONObject): JSONObject {
        val list = Lists.load(c)
        val o = openInvite(c, list, body.opt("token"), body.optBoolean("bare"))
        val owner = o.invite.getString("owner")
        if (o.own) throw refuse(409, "own_invite")
        if (incoming(list, owner) != null) throw refuse(409, "already_connected")
        val groups = Store.loadGroups(c)
        var shareBack: Group? = null
        Json.str(body, "shareBack")?.let { id ->
            shareBack = groups.firstOrNull { it.record.optString("u") == id } ?: throw refuse(404, "group_not_found")
            if (outgoing(list, owner) != null || shareBack!!.record.optBoolean("t")) shareBack = null
        }
        val name = myName(c)
        val books = (body.opt("books") as? JSONArray)?.let { a -> (0 until a.length()).map { s(a.opt(it)) } }
        val created = now()

        if (o.invite.optBoolean("approval")) {
            val request = JSONObject().put("type", "request").put("r", c.userId).put("g", o.content.opt("g")).put("inv", o.tokenHash).put("n", name).put("c", created)
            shareBack?.let { request.put("sb", payload(it.record)) }
            Lists.post(c, list, owner, request)
            Lists.update(c) { l ->
                Lists.remove(l, "sent", "o", owner)
                val sent = JSONObject().put("o", owner).put("c", created)
                InboxRules.name(o.preview.opt("n"))?.let { sent.put("n", it) } // whom I asked (the invite's own word, cleaned), for my waiting requests
                if (books != null) sent.put("b", Json.array(books))
                shareBack?.let { sent.put("sg", it.record.optString("u")) } // the share-back offered: accepted with out_added (Lists)
                l.getJSONArray("sent").put(sent)
            }
            return JSONObject().put("state", "pending")
        }

        if (Json.str(o.content, "k") == null) throw refuse(404, "invite_invalid")
        if (o.invite.optString("kind") == SINGLE && c.v2("invites/use", JSONObject().put("tokenHash", o.tokenHash)).optInt("rc", -1) != 0) {
            throw refuse(404, "invite_invalid")
        }
        val mailbox = createMailbox(c, owner, c.keys.identity.bundle(), o.content)
        Lists.post(c, list, owner, JSONObject().put("type", "accepted").put("m", mailbox).put("r", c.userId).put("g", o.content.opt("g"))
            .put("p", o.content.opt("p")).put("inv", o.tokenHash).put("single", o.invite.optString("kind") == SINGLE).put("n", name).put("c", created))
        consent(c, list, owner, c.userId, "shared", s(o.content.opt("g")), name)
        val pinned = list.getJSONObject("fps").opt(owner)
        Lists.update(c) { l ->
            if (pinned != null) l.getJSONObject("fps").put(owner, pinned)
            if (Lists.find(l, "in", "m", mailbox) == null) {
                val entry = JSONObject().put("m", mailbox).put("o", owner).put("c", created)
                if (books != null) {
                    val ab = l.optJSONArray("ab")
                    val known = Json.objects(ab).map { s(it.opt("id")) }.toSet()
                    entry.put("b", Json.array(if (ab != null) books.filter { it in known } else books))
                }
                l.getJSONArray("in").put(entry)
            }
        }
        shareBack?.let { shareWith(c, owner, it.record, nameOf(InboxRules.name(o.preview.opt("n")))) }
        return JSONObject().put("state", "connected")
    }

    /** I share one of my groups with someone: mailbox, my list, their inbox, my log. */
    fun shareWith(c: Ctx, recipient: String, record: JSONObject, recipientName: Any?, dr: JSONObject? = null): String {
        var mailbox: String? = null
        val plan = Alias.plan(c)
        Lists.update(c) { list ->
            val entry = JSONObject().put("r", recipient).put("g", record.getString("u")).put("t", if (dr != null) "business" else "person")
                .put("n", orNull(recipientName)).put("c", now())
            if (mailbox == null) {
                val id = UUID.randomUUID().toString()
                mailbox = createMailbox(c, recipient, Lists.bundleOf(c, list, recipient), keyFor(plan, record, entry, id), id)
            }
            if (Lists.find(list, "out", "m", mailbox) == null) {
                entry.put("m", mailbox)
                if (dr != null) entry.put("dr", Json.copy(dr)) // an answer to a company's data request (§7.14)
                list.getJSONArray("out").put(entry)
            }
            plan.store(list)
        }
        val list = Lists.load(c)
        val event = JSONObject().put("type", "shared").put("m", mailbox).put("o", c.userId).put("c", now())
        if (dr != null) event.put("dr", Json.copy(dr))
        Lists.post(c, list, recipient, event)
        consent(c, list, c.userId, recipient, "shared", record.getString("u"), recipientName)
        notify(c, record, listOf(JSONObject().put("m", mailbox).put("r", recipient)))
        // a new recipient of an aliased entry: its prefix, generation and own address (pa)
        if (plan.visible(record.getString("u")).isNotEmpty()) runCatching { reboxAliases(c, plan.profile) }.onFailure { Log.w(TAG, "Individual addresses are boxed later", it) }
        return mailbox!!
    }

    // ------------------------------------------------------------------ connections

    /** Converted mailboxes whose key came signed: their entry in list.mig goes (dropMig). */
    private val signedSince = HashSet<String>()

    private fun dropMig(c: Ctx) {
        val done = synchronized(signedSince) { signedSince.toList().also { signedSince.clear() } }
        if (done.isEmpty()) return
        Lists.update(c) { l -> l.optJSONObject("mig")?.let { mig -> for (m in done) mig.remove(m) } }
    }

    /** A mailbox's key, opened and checked: signed by the owner or by me; unsigned only as converted (§12). */
    fun openMailboxKey(c: Ctx, list: JSONObject, upsert: JSONObject, owner: String, ownerBundle: Identity.PublicBundle?): JSONObject {
        val context = "mailbox:" + upsert.getString("mailbox")
        val o = Lists.openBox(c, list, context, B64.dec(upsert.getString("wrappedKey")))
        if (!o.opened.signed()) {
            // converted (§12): unsigned, until the owner's app re-keys; never a later key version than the conversion's
            val allowed = list.optJSONObject("mig")?.opt(upsert.getString("mailbox")) as? Number
            val key = Lists.parse(o.opened.plaintext())
            if (allowed == null || upsert.optInt("keyVersion") > allowed.toInt() || !(key.opt("kv") is Number && key.getInt("kv") <= allowed.toInt())) {
                throw SecurityException("unsigned mailbox key")
            }
            key.remove("pa") // addresses only from the owner
            return key
        }
        // signed: from now on no unsigned key is taken for this mailbox (a server could otherwise slip in its own)
        if (list.optJSONObject("mig")?.has(upsert.getString("mailbox")) == true) synchronized(signedSince) { signedSince.add(upsert.getString("mailbox")) }
        for (signer in listOf(ownerBundle, o.identity.bundle(), c.keys.identity.bundle())) {
            if (signer == null) continue
            try {
                val key = Lists.parse(o.opened.verifiedBy(signer, context, o.fp))
                // the addresses given to me (pa) count only in a key the owner signed (docs/alias-mail-draft.md §3)
                if (signer !== ownerBundle) key.remove("pa")
                return key
            } catch (e: Exception) {
                // try the next signer
            }
        }
        throw SecurityException("mailbox key not from its owner $owner")
    }

    /** One received card: the entry of in, the mailbox as synced, its key, the view's contents. */
    class Received(val entry: JSONObject, val mailbox: JSONObject, val key: JSONObject?, val contact: JSONObject?, val photo: JSONObject?)

    /** What I receive: for each entry of in, the owner's view now (or unavailable). */
    fun incomingViews(c: Ctx, list: JSONObject): List<Received> {
        val entries = Lists.arr(list, "in")
        if (entries.isEmpty()) return emptyList()
        val sync = c.v2("sync", JSONObject().put("mailboxes", Json.array(entries.map { JSONObject().put("m", it.opt("m")) })))
        val active = Json.objects(sync.optJSONArray("upserts")).associateBy { s(it.opt("mailbox")) }
        val owners = Lists.bundles(c, list, entries.map { s(it.opt("o")) })
        val keysOf = HashMap<String, JSONObject>()
        for (entry in entries) {
            val m = s(entry.opt("m"))
            val up = active[m] ?: continue
            val owner = s(entry.opt("o"))
            try {
                val ob = owners[owner]?.takeIf { !it.changed }?.bundle
                keysOf[m] = Json.guarded { openMailboxKey(c, list, up, owner, ob) }
            } catch (e: Exception) {
                Log.w(TAG, "A mailbox key does not open", e)
            }
        }
        try {
            dropMig(c)
        } catch (e: Exception) {
            Log.w(TAG, "Converted keys are still allowed", e)
        }
        val ids = keysOf.values.map { it.getString("p") }.distinct()
        val views = if (ids.isEmpty()) JSONObject() else c.v2("views/read", JSONObject().put("ids", Json.array(ids))).optJSONObject("views") ?: JSONObject()
        val out = ArrayList<Received>()
        for (entry in entries) {
            val m = s(entry.opt("m"))
            val up = active[m] ?: continue
            val key = keysOf[m]
            val view = key?.let { views.optJSONObject(it.getString("p")) }
            var contact: JSONObject? = null
            var photo: JSONObject? = null
            if (key != null && view != null && view.optInt("keyVersion") == key.optInt("kv", 1)) {
                try {
                    // Lists.parse refuses a view nested deeper than Json.MAX_DEPTH; guarded: an Error from one
                    // view's data is that view's failure (security review 2026-12-15, M1)
                    Json.guarded {
                        val opened = Lists.parse(Aead.open(B64.dec(key.getString("k")), B64.dec(view.getString("data")),
                            Tokens.viewAad(UUID.fromString(key.getString("p")), key.optInt("kv", 1))))
                        // checked as the owner's own data is, but tolerantly: bad entries go, not the view (review 2026-12-15)
                        contact = Contact.cleanReceived(Alias.merge(opened.optJSONObject("c"), key.optJSONObject("pa")))
                        photo = opened.optJSONObject("ph")
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "A view does not open", e)
                }
            }
            out.add(Received(entry, up, key, contact, photo))
        }
        return out
    }

    private val teamCache = HashMap<String, JSONObject>()

    /** The team account's id, or null (no team, or this is the team account). */
    fun teamAccount(c: Ctx): String? = try {
        val config = synchronized(teamCache) { teamCache[c.userId] } ?: c.v2("team/config").also { synchronized(teamCache) { teamCache[c.userId] = it } }
        Json.str(config, "account")
    } catch (e: Exception) {
        Log.w(TAG, "The team is not known", e)
        null
    }

    fun listConnections(c: Ctx): JSONObject {
        val list = Lists.load(c)
        val team = teamAccount(c)
        val outgoingList = Lists.arr(list, "out").map { e ->
            val r = JSONObject().put("recipient", e.opt("r")).put("group", e.opt("g")).put("type", e.optString("t").ifEmpty { "person" })
                .put("since", e.opt("c")).put("name", nameOf(e.opt("n")))
            if (team != null && s(e.opt("r")) == team) r.put("team", true)
            r
        }
        val received = incomingViews(c, list)
        contactPhotos = received.filter { it.photo != null }.associate { s(it.entry.opt("o")) to it.photo!! }
        val incomingList = received.map { x ->
            val r = JSONObject().put("owner", x.entry.opt("o"))
            x.mailbox.opt("viewVersion")?.takeIf { it != JSONObject.NULL }?.let { r.put("version", it) }
            r.put("updated", x.mailbox.opt("updated"))
            if (x.contact != null) r.put("contact", x.contact) else r.put("unavailable", true)
            r.put("books", x.entry.optJSONArray("b") ?: JSONArray())
            r
        }
        // each request with the fingerprint of the key an approval would be sealed to (§9), to compare before approving
        val requests = Lists.arr(list, "req")
        val askers = if (requests.isEmpty()) emptyMap() else try {
            Lists.bundles(c, list, requests.map { s(it.opt("r")) })
        } catch (e: Exception) {
            emptyMap()
        }
        val pending = requests.map { e ->
            val b = askers[s(e.opt("r"))]
            JSONObject().put("requester", e.opt("r")).put("group", e.opt("g")).put("since", e.opt("c")).put("name", nameOf(InboxRules.name(e.opt("n"))))
                .put("fingerprint", if (b != null) Lists.fingerprintText(b.fp) else "").put("changed", b?.changed == true)
        }
        // my own requests still waiting for the other's approval (no name for those sent before names were kept)
        val waiting = Lists.arr(list, "sent").map { e -> JSONObject().put("owner", e.opt("o")).put("since", e.opt("c")).put("name", nameOf(e.opt("n"))) }
        return JSONObject().put("outgoing", Json.array(outgoingList)).put("incoming", Json.array(incomingList)).put("pending", Json.array(pending))
            .put("waiting", Json.array(waiting))
    }

    fun approve(c: Ctx, body: JSONObject): JSONObject {
        val requester = Json.str(body, "requester")
        var list = Lists.load(c)
        val request = requester?.let { Lists.find(list, "req", "r", it) } ?: throw refuse(404, "request_not_found")
        requester!!
        if (outgoing(list, requester) != null) {
            Lists.update(c) { l -> Lists.remove(l, "req", "r", requester) }
            Lists.post(c, list, requester, JSONObject().put("type", "request_closed").put("o", c.userId))
            return JSONObject().put("state", "connected")
        }
        val groups = Store.loadGroups(c)
        val found = groups.firstOrNull { it.record.optString("u") == s(request.opt("g")) }
        val group = if (found != null && !found.record.optBoolean("t")) found else Store.ensureDefaultGroup(c, groups)
        val plan = Alias.plan(c)
        val requestName = nameOf(request.opt("n"))
        val draft = JSONObject().put("r", requester).put("g", group.record.getString("u")).put("t", "person").put("n", requestName)
        val mailboxId = UUID.randomUUID().toString()
        val mailbox = createMailbox(c, requester, Lists.bundleOf(c, list, requester), keyFor(plan, group.record, draft, mailboxId), mailboxId)
        var back: String? = null
        val sb = request.optJSONObject("sb")
        if (sb != null && Json.str(sb, "k") != null && Json.str(sb, "p") != null && incoming(list, requester) == null) {
            val p = sb.getString("p")
            val current = c.v2("views/read", JSONObject().put("ids", JSONArray().put(p))).optJSONObject("views")?.optJSONObject(p)
            if (current != null && current.optInt("keyVersion") == sb.optInt("kv", 1)) back = createMailbox(c, requester, c.keys.identity.bundle(), sb)
        }
        val created = now()
        list = Lists.update(c) { l ->
            Lists.remove(l, "req", "r", requester)
            if (Lists.find(l, "out", "m", mailbox) == null) {
                l.getJSONArray("out").put(JSONObject().put("m", mailbox).put("r", requester).put("g", group.record.getString("u")).put("t", "person")
                    .put("n", requestName).put("c", created))
            }
            plan.store(l)
            if (back != null && Lists.find(l, "in", "m", back) == null) l.getJSONArray("in").put(JSONObject().put("m", back).put("o", requester).put("c", created))
        }
        Lists.post(c, list, requester, JSONObject().put("type", "shared").put("m", mailbox).put("o", c.userId).put("c", created))
        Lists.post(c, list, requester, JSONObject().put("type", "request_closed").put("o", c.userId))
        consent(c, list, c.userId, requester, "shared", group.record.getString("u"), requestName)
        notify(c, group.record, listOf(JSONObject().put("m", mailbox).put("r", requester)))
        if (back != null) {
            val name = myName(c)
            Lists.post(c, list, requester, JSONObject().put("type", "out_added").put("m", back).put("r", c.userId).put("g", sb!!.opt("g")).put("n", name).put("c", created))
            consent(c, list, requester, c.userId, "shared", s(sb.opt("g")), name)
        }
        if (plan.visible(group.record.getString("u")).isNotEmpty()) runCatching { reboxAliases(c, plan.profile) }.onFailure { Log.w(TAG, "Individual addresses are boxed later", it) }
        return JSONObject().put("state", "connected")
    }

    fun reject(c: Ctx, body: JSONObject): JSONObject {
        val requester = Json.str(body, "requester")
        var found = false
        val list = Lists.update(c) { l -> found = requester != null && Lists.remove(l, "req", "r", requester) }
        if (!found) throw refuse(404, "request_not_found")
        runCatching { Lists.post(c, list, requester!!, JSONObject().put("type", "request_closed").put("o", c.userId)) }
        return JSONObject().put("ok", true)
    }

    fun move(c: Ctx, body: JSONObject): JSONObject {
        val recipient = Json.str(body, "recipient")
        val list = Lists.load(c)
        val entry = recipient?.let { outgoing(list, it) } ?: throw refuse(404, "connection_not_found")
        if (recipient == teamAccount(c)) throw refuse(409, "team_required")
        // a company gets what its data request asked for, in its own group (§7.14)
        if (entry.optString("t") == "business") throw refuse(409, "business_fixed")
        val groups = Store.loadGroups(c)
        val target = groups.firstOrNull { it.record.optString("u") == Json.str(body, "group") } ?: throw refuse(404, "group_not_found")
        if (target.record.optBoolean("t")) throw refuse(409, "team_group")
        val previous = groups.firstOrNull { it.record.optString("u") == s(entry.opt("g")) }
        if (previous != null && previous.record.optString("u") == target.record.optString("u")) return JSONObject().put("ok", true)
        val plan = Alias.plan(c)
        moveShare(c, list, entry, target.record, plan)
        Lists.update(c) { l ->
            outgoing(l, recipient)?.put("g", target.record.getString("u"))
            plan.store(l)
        }
        if (previous != null) rotate(c, previous)
        return JSONObject().put("ok", true)
    }

    private fun moveShare(c: Ctx, list: JSONObject, entry: JSONObject, record: JSONObject, plan: Alias.Plan) {
        val to = Lists.bundleOf(c, list, s(entry.opt("r")))
        rewrap(c, s(entry.opt("r")), s(entry.opt("m")), to, keyFor(plan, record, entry, s(entry.opt("m"))))
        consent(c, list, c.userId, s(entry.opt("r")), "moved", record.getString("u"), nameOf(entry.opt("n")))
        notify(c, record, listOf(entry))
    }

    fun removeRecipient(c: Ctx, body: JSONObject): JSONObject {
        val recipient = Json.str(body, "recipient")
        val list = Lists.load(c)
        val entry = recipient?.let { outgoing(list, it) } ?: throw refuse(404, "connection_not_found")
        if (recipient == teamAccount(c)) throw refuse(409, "team_required")
        var told = true
        if (entry.optString("t") == "business") {
            // a company is told, and confirms it into my log (§7.14); its terms oblige it to delete the data
            try {
                Lists.post(c, list, recipient!!, JSONObject().put("type", "removed").put("m", entry.opt("m")))
            } catch (e: Exception) {
                Log.w(TAG, "The company could not be told", e)
                told = false // the user is told instead (security review B31)
            }
        }
        c.v2("mailboxes/revoke", JSONObject().put("id", entry.opt("m")))
        Lists.update(c) { l ->
            Alias.retire(l, outgoing(l, recipient)) // its addresses stay known as retired (list.ald)
            Lists.remove(l, "out", "r", recipient)
        }
        consent(c, list, c.userId, recipient!!, "revoked", null, nameOf(entry.opt("n")))
        Store.loadGroups(c).firstOrNull { it.record.optString("u") == s(entry.opt("g")) }?.let { rotate(c, it) }
        return JSONObject().put("ok", true).also { if (!told) it.put("noticeFailed", true) }
    }

    fun leave(c: Ctx, body: JSONObject): JSONObject {
        val owner = Json.str(body, "owner")
        val list = Lists.load(c)
        val entry = owner?.let { incoming(list, it) } ?: throw refuse(404, "connection_not_found")
        c.v2("mailboxes/revoke", JSONObject().put("id", entry.opt("m")))
        Lists.update(c) { l -> Lists.remove(l, "in", "m", entry.opt("m")) }
        try {
            Lists.post(c, list, owner!!, JSONObject().put("type", "left").put("m", entry.opt("m")))
            consent(c, list, owner, c.userId, "left", null, myName(c))
        } catch (e: Exception) {
            Log.w(TAG, "The owner could not be told", e)
        }
        return JSONObject().put("ok", true)
    }

    /**
     * A new key for a group: those who kept the old one cannot read later versions of the view. The view is sealed
     * with the new key; every remaining member and every open invite of the group gets it.
     */
    fun rotate(c: Ctx, group: Group) {
        val r = group.record
        r.put("k", B64.enc(Aead.newKey())).put("kv", r.optInt("kv", 1) + 1).put("rk", 1)
        Store.storeGroup(c, group)
        val state = Store.loadProfile(c)
        Store.refreshViews(c, state.profile, state.photo, listOf(group))
        val plan = Alias.plan(c, state.profile)
        val list = Lists.load(c)
        val gid = r.getString("u")
        val members = Lists.arr(list, "out").filter { s(it.opt("g")) == gid }
        val bundles = Lists.bundles(c, list, members.map { s(it.opt("r")) })
        val waiting = HashSet<String>()
        for (entry in members) {
            val b = bundles[s(entry.opt("r"))]
            if (b == null || b.changed) waiting.add(s(entry.opt("m")))
            else rewrap(c, s(entry.opt("r")), s(entry.opt("m")), b.bundle, keyFor(plan, r, entry, s(entry.opt("m"))))
        }
        Lists.update(c) { l ->
            for (e in Lists.arr(l, "out")) {
                if (s(e.opt("g")) != gid) continue
                if (s(e.opt("m")) in waiting) e.put("pk", 1) else e.remove("pk")
            }
            plan.store(l)
        }
        val t = System.currentTimeMillis()
        for (invite in Lists.arr(list, "inv")) {
            val expires = runCatching { Instant.parse(invite.getString("e")).toEpochMilli() }.getOrDefault(0L)
            if (s(invite.opt("g")) != gid || expires <= t || invite.optBoolean("a")) continue
            c.v2("invites/rekey", JSONObject().put("tokenHash", invite.opt("id")).put("groupKey", sealedInvite(invite.getString("tk"), payload(r))))
        }
        notify(c, r, members)
    }

    /**
     * People whose key changed with a statement from their old one (§9): the pin follows, my mailboxes to them get
     * the group key boxed to the new identity. Returns how many were followed.
     */
    fun followRotations(c: Ctx): Int {
        val list = Lists.load(c)
        val rtd = list.optJSONObject("rtd")
        val pending = rtd?.keys()?.asSequence()?.toList() ?: emptyList()
        val ids = (Lists.arr(list, "out").map { s(it.opt("r")) } + Lists.arr(list, "dlg").map { s(it.opt("u")) } + pending).distinct()
        if (ids.isEmpty()) return 0
        val found = Lists.bundles(c, list, ids)
        keyConflicts(c, list, found)
        val rotated = (list.optJSONObject("rtd")?.keys()?.asSequence()?.toList() ?: emptyList()).filter { found[it]?.changed == false }
        if (rotated.isEmpty()) return 0
        val groups = Store.loadGroups(c)
        val plan = Alias.plan(c)
        for (e in Lists.arr(list, "out")) {
            val r = s(e.opt("r"))
            if (r !in rotated) continue
            groups.firstOrNull { it.record.optString("u") == s(e.opt("g")) }?.let { rewrap(c, r, s(e.opt("m")), found[r]!!.bundle, keyFor(plan, it.record, e, s(e.opt("m")))) }
        }
        Lists.update(c) { l ->
            plan.store(l)
            for (id in rotated) {
                // the key followed away from: a second successor of it later means a conflict (Lists.bundles)
                val before = Json.str(l.getJSONObject("fps"), id)
                if (before != null && before != found[id]!!.fp) {
                    if (l.opt("rh") !is JSONObject) l.put("rh", JSONObject())
                    val earlier = (Json.strings(l.getJSONObject("rh").optJSONArray(id)) + before).takeLast(8)
                    l.getJSONObject("rh").put(id, Json.array(earlier))
                }
                l.getJSONObject("fps").put(id, found[id]!!.fp)
                l.optJSONObject("rtd")?.remove(id)
            }
            for (d in Lists.arr(l, "dlg")) if (s(d.opt("u")) in rotated) d.remove("rw")
        }
        for (id in rotated) {
            val delegateName = Lists.find(list, "dlg", "u", id)?.let { Json.str(it, "nm") }
            val name: Any? = Lists.find(list, "out", "r", id)?.opt("n")?.takeIf { it != JSONObject.NULL && it != "" }
                ?: delegateName?.ifEmpty { null }?.let { JSONObject().put("g", it) }
            runCatching { note(c, id, "keychanged", name) }.onFailure { Log.w(TAG, "No log entry for a key change", it) }
        }
        return rotated.size
    }

    /**
     * Key conflicts (decided 2026-12-08), as the web's sharing.js: someone's key has two successors, so a key I followed
     * may not be theirs. The pin stays and nothing more is wrapped for them; the groups I share with them get new keys;
     * the sharing log says so. Each conflicting key once (list.kc).
     */
    private fun keyConflicts(c: Ctx, list: JSONObject, found: Map<String, Lists.Bundle>) {
        val ids = found.filter { (id, b) -> b.conflict && Json.str(list.optJSONObject("kc"), id) != b.fp }.keys.toList()
        if (ids.isEmpty()) return
        Lists.update(c) { l ->
            if (l.opt("kc") !is JSONObject) l.put("kc", JSONObject())
            for (id in ids) l.getJSONObject("kc").put(id, found[id]!!.fp)
        }
        val shared = Lists.arr(list, "out").filter { s(it.opt("r")) in ids }.map { s(it.opt("g")) }.toSet()
        for (g in Store.loadGroups(c)) {
            if (g.record.optString("u") in shared) runCatching { rotate(c, g) }.onFailure { Log.w(TAG, "A group key is not renewed yet", it) }
        }
        for (id in ids) {
            val delegateName = Lists.find(list, "dlg", "u", id)?.let { Json.str(it, "nm") }
            val name: Any? = (Lists.find(list, "out", "r", id) ?: Lists.find(list, "in", "o", id))?.opt("n")?.takeIf { it != JSONObject.NULL && it != "" }
                ?: delegateName?.ifEmpty { null }?.let { JSONObject().put("g", it) }
            runCatching { note(c, id, "keyconflict", name) }.onFailure { Log.w(TAG, "No log entry for a key conflict", it) }
        }
    }

    /** Members who could not get their group's current key (old kind, changed key): they get it now if they can. */
    fun completePending(c: Ctx): Int {
        val list = Lists.load(c)
        val waiting = Lists.arr(list, "out").filter { it.has("pk") }
        if (waiting.isEmpty()) return 0
        val groups = Store.loadGroups(c)
        val bundles = Lists.bundles(c, list, waiting.map { s(it.opt("r")) })
        val done = HashSet<String>()
        val plan = Alias.plan(c)
        for (entry in waiting) {
            val b = bundles[s(entry.opt("r"))]
            val group = groups.firstOrNull { it.record.optString("u") == s(entry.opt("g")) }
            if (b == null || b.changed || group == null) continue
            val r = rewrap(c, s(entry.opt("r")), s(entry.opt("m")), b.bundle, keyFor(plan, group.record, entry, s(entry.opt("m"))))
            if (r.optInt("rc", -1) == 0) notify(c, group.record, listOf(entry))
            done.add(s(entry.opt("m")))
        }
        if (done.isNotEmpty()) Lists.update(c) { l ->
            for (e in Lists.arr(l, "out")) if (s(e.opt("m")) in done) e.remove("pk")
            plan.store(l)
        }
        return done.size
    }

    /**
     * Individual addresses (docs/alias-mail-draft.md §3): every recipient whose addresses changed (set up or renewed,
     * a new generation, the exception, an aliased entry added, removed or moved into or out of its group, a key the
     * recipient wrote itself) gets its mailbox key boxed again with its pa. Seen from the hash on the list entry (pah).
     * Prefix and generation are written first (alp, alg). Public pages carry theirs in their view (Store.pageAliases).
     * Returns how many were boxed again.
     */
    fun reboxAliases(c: Ctx, profile: JSONObject? = null): Int {
        val plan = Alias.plan(c, profile)
        var list = Lists.load(c)
        if (plan.entries.isEmpty() && Lists.arr(list, "out").none { it.has("pah") }) return 0 // nothing to do
        // prefix and generation first, once (first writer wins), so every device gives the same address
        val fresh = Lists.arr(list, "out").filter { !it.has("alp") && plan.visible(s(it.opt("g"))).isNotEmpty() }
        if (fresh.isNotEmpty()) {
            val prefixes = fresh.associate { s(it.opt("r")) to Alias.prefixOf(it) }
            list = Lists.update(c) { l -> plan.assignPrefixes(l, prefixes) }
        }
        val groups = Store.loadGroups(c)
        val byId = groups.associateBy { it.record.optString("u") }
        val todo = Lists.arr(list, "out").filter { e ->
            val g = byId[s(e.opt("g"))] ?: return@filter false
            !e.has("pk") && Alias.hash(plan.pa(e, g.record.getString("u"))) != Json.str(e, "pah")
        }
        var count = 0
        if (todo.isNotEmpty()) {
            val bundles = Lists.bundles(c, list, todo.map { s(it.opt("r")) })
            for (e in todo) {
                val b = bundles[s(e.opt("r"))]
                if (b == null || b.changed) continue
                val record = byId.getValue(s(e.opt("g"))).record
                val r = rewrap(c, s(e.opt("r")), s(e.opt("m")), b.bundle, keyFor(plan, record, e, s(e.opt("m"))))
                if (r.optInt("rc", -1) == 0) {
                    notify(c, record, listOf(e))
                    count++
                }
            }
            Lists.update(c) { l -> plan.store(l) }
        }
        return count
    }

    // ------------------------------------------------------------------ hooks from the profile and groups

    init {
        /** A view changed: its members' mailboxes get the new version, their devices a push. */
        Store.viewListeners.add { c, changed ->
            val list = Lists.load(c)
            for (group in changed) notify(c, group.record, Lists.arr(list, "out").filter { s(it.opt("g")) == group.record.optString("u") })
        }
    }

    /** Before a group is deleted: its members move to the default group, its invites end. */
    fun onGroupDeleted(c: Ctx, group: Group, groups: MutableList<Group>) {
        val fallback = groups.firstOrNull { it.record.optBoolean("d") } ?: Store.ensureDefaultGroup(c, groups)
        val gid = group.record.getString("u")
        // a company gets exactly its data request's group: without it the connection ends, never a wider group (§7.14)
        for (e in Lists.arr(Lists.load(c), "out").filter { s(it.opt("g")) == gid && it.optString("t") == "business" }) {
            removeRecipient(c, JSONObject().put("recipient", s(e.opt("r"))))
        }
        val list = Lists.load(c)
        val plan = Alias.plan(c)
        for (entry in Lists.arr(list, "out").filter { s(it.opt("g")) == gid }) moveShare(c, list, entry, fallback.record, plan)
        val invites = Lists.arr(list, "inv").filter { s(it.opt("g")) == gid }
        Lists.update(c) { l ->
            for (e in Lists.arr(l, "out")) if (s(e.opt("g")) == gid) e.put("g", fallback.record.getString("u"))
            plan.store(l)
            for (i in invites) Lists.remove(l, "inv", "id", i.opt("id"))
        }
        for (i in invites) c.v2("invites/delete", JSONObject().put("tokenHash", i.opt("id")))
    }

    // ------------------------------------------------------------------ sharing log

    fun consentList(c: Ctx, body: JSONObject): JSONObject {
        val before = body.opt("before")?.takeIf { it != JSONObject.NULL && it != "" }
        val r = c.v2("consent/list", if (before != null) JSONObject().put("before", before) else JSONObject())
        val groupNames = Store.loadGroups(c).associate { it.record.optString("u") to it.record.opt("n") }
        val list = Lists.load(c)
        val names = Lists.arr(list, "out").filter { it.opt("n").let { n -> n != null && n != JSONObject.NULL && n != "" } }.associate { s(it.opt("r")) to it.opt("n") }
        val events = JSONArray()
        for (e in Json.objects(r.optJSONArray("events"))) {
            val event = JSONObject().put("id", e.opt("id")).put("time", e.opt("time")).put("action", e.opt("action"))
            val counterpart = Json.str(e, "counterpart")?.ifEmpty { null }
            if (counterpart != null) event.put("counterpart", counterpart)
            var name: Any? = null
            Json.str(e, "name")?.ifEmpty { null }?.let { sealed ->
                try {
                    name = Json.guarded { Lists.parse(Lists.openBox(c, list, "consent:${c.userId}", B64.dec(sealed)).opened.plaintext()).opt("n")?.takeIf { it != JSONObject.NULL } }
                } catch (x: Exception) {
                    // not readable: fall back to the current connection's name
                }
            }
            if (name == null && counterpart != null) name = names[counterpart]
            if (name != null) event.put("name", name)
            e.opt("detail")?.takeIf { it != JSONObject.NULL && it != "" }?.let { event.put("detail", it) }
            Json.str(e, "group")?.ifEmpty { null }?.let { g ->
                event.put("group", g)
                if (groupNames.containsKey(g)) event.put("groupName", groupNames[g])
            }
            events.put(event)
        }
        val out = JSONObject().put("events", events)
        r.opt("next")?.takeIf { it != JSONObject.NULL && it != "" }?.let { out.put("next", it) }
        r.opt("escrow")?.takeIf { it != JSONObject.NULL && it != false }?.let { out.put("escrow", it) }
        return out
    }
}
