package monster.mycontact.business

import monster.mycontact.android.api.ApiException
import monster.mycontact.android.e2e.B64
import monster.mycontact.android.e2e.Json
import monster.mycontact.android.e2e.ListMarks
import monster.mycontact.android.e2e.Transport
import monster.mycontact.android.e2e.Verify
import monster.mycontact.crypto.AccountKeys
import monster.mycontact.crypto.Aead
import monster.mycontact.crypto.Box
import monster.mycontact.crypto.Identity
import monster.mycontact.crypto.Kdf
import monster.mycontact.crypto.Tokens
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.util.UUID

/**
 * The test vectors of PROTOCOL.md (vectors/business-v1.json): every step a company client does, and one whole pull
 * against a stand-in server. The library must pass them; other implementations check themselves against the file.
 *
 * Writing them anew (new keys, same contents): MONSTER_WRITE_VECTORS=1 ./gradlew test (in the app repository: :monster-business:test)
 */
class BusinessVectorsTest {

    private val file = File("vectors/business-v1.json")

    @Test
    fun vectors() {
        assumeTrue(System.getenv("MONSTER_WRITE_VECTORS") == null)
        check(JSONObject(file.readText()))
    }

    /** The match keys of attestations (the same as the server's own). */
    @Test
    fun matchKeys() {
        val m = JSONObject(File("vectors/match-keys.json").readText())
        fun pairs(name: String) = m.getJSONArray(name).let { a -> (0 until a.length()).map { a.getJSONArray(it) } }
        for (n in pairs("norm")) assertEquals(n.getString(1), Verify.norm(n.getString(0)))
        for (n in pairs("name")) assertEquals(n.getString(1), Verify.nameKey(n.getJSONArray(0).getString(0), n.getJSONArray(0).getString(1)))
        for (n in pairs("address")) assertEquals(n.getString(1), n.getJSONArray(0).let { Verify.addressKey(it.getString(0), it.getString(1), it.getString(2)) })
        for (n in pairs("mail")) assertEquals(n.getString(1), Verify.mailKey(n.getString(0)))
        for (h in Json.objects(m.getJSONArray("hash"))) assertEquals(h.getString("h"), Verify.hash(h.getString("t"), h.getString("salt"), h.getString("key")))
    }

    /** Aliased mail entries ({id, t, al: 1}) are filled in from pa, or left out without it (PROTOCOL.md §8). */
    @Test
    fun mergeAliases() {
        val vf = JSONArray().put(JSONObject().put("st", "{}").put("sg", "x").put("s", "y"))
        val card = JSONObject().put("m", JSONArray()
            .put(JSONObject().put("id", "m1").put("t", "Work").put("al", 1))
            .put(JSONObject().put("id", "m2").put("t", "Home").put("al", 1))
            .put(JSONObject().put("id", "m3").put("t", "Other").put("a", "real@example.org"))
            .put(JSONObject().put("id", "m4").put("t", "Other").put("al", 1)))
        val pa = JSONObject().put("m1", JSONObject().put("a", "acme.k7q2m9ab@example.org").put("vf", vf))
            .put("m3", JSONObject().put("a", "not-used@example.org")).put("m4", JSONObject().put("vf", vf))
        val got = BusinessViews.merge(card, pa).getJSONArray("m")
        assertEquals(listOf("m1", "m3"), Json.objects(got).map { it.getString("id") })
        assertEquals("acme.k7q2m9ab@example.org", got.getJSONObject(0).getString("a"))
        assertEquals(Json.canonical(vf), Json.canonical(got.getJSONObject(0).getJSONArray("vf")))
        assertEquals("real@example.org", got.getJSONObject(1).getString("a"))
        val none = BusinessViews.merge(JSONObject().put("m", JSONArray().put(JSONObject().put("id", "m1").put("al", 1))), null)
        assertEquals(0, none.getJSONArray("m").length())
    }

    /** Withdrawn values (PROTOCOL.md §8.1): the pure comparison of a state and a pull's result, and the next state. */
    @Test
    fun withdrawn() {
        val section = JSONObject(file.readText()).getJSONObject("withdrawn")
        assertEquals(Json.canonical(JSONObject(WITHDRAWN)), Json.canonical(section))
        for (case in Json.objects(section.getJSONArray("cases"))) {
            val name = case.getString("name")
            val previous = case.opt("previous") as? JSONObject
            val current = case.getJSONObject("current")
            val got = JSONArray(Withdrawals.withdrawn(previous, current).map { it.toJson() })
            assertEquals(name, Json.canonical(case.getJSONArray("expect")), Json.canonical(got))
            assertEquals(name, Json.canonical(case.getJSONObject("next")), Json.canonical(Withdrawals.next(previous, current)))
        }
    }

    /** The same with the keyed state (§8.1, security review 2026-12-15 M21): hashes under the state key, kept as vk. */
    @Test
    fun withdrawnKeyed() {
        val section = JSONObject(file.readText()).getJSONObject("withdrawnKeyed")
        val key = Withdrawals.stateKey(unhex(section.getString("accountKeyHex")))
        assertEquals(section.getString("stateKeyHex"), hex(key))
        for (case in Json.objects(section.getJSONArray("cases"))) {
            val name = case.getString("name")
            val previous = case.optJSONObject("previous")
            val current = case.getJSONObject("current")
            val got = JSONArray(Withdrawals.withdrawn(previous, current, key).map { it.toJson() })
            assertEquals(name, Json.canonical(case.getJSONArray("expect")), Json.canonical(got))
            assertEquals(name, Json.canonical(case.getJSONObject("next")), Json.canonical(Withdrawals.next(previous, current, key)))
        }
    }

    /**
     * Withdrawn values in a whole pull: the scenario's first pull reports none and stores the state; a state that holds
     * an entry the card no longer has reports it, again with each pull(false) until confirmRemovals(pull) saves the
     * state.
     */
    @Test
    fun withdrawnInAPull() {
        assumeTrue(System.getenv("MONSTER_WRITE_VECTORS") == null)
        val s = JSONObject(file.readText()).getJSONObject("scenario")
        val server = Stand(s.getJSONObject("server"))
        val pin = listOf(s.getJSONObject("server").getJSONObject("verifyKey").getString("fp"))
        val now = Instant.parse(s.getString("now"))
        val store = Withdrawals.MemoryStore()
        // the rollback marks are global: this test pulls the scenario several times, with marks of its own
        val marks = ListMarks.store
        ListMarks.store = object : ListMarks.Store {
            private val m = HashMap<String, Long>()
            override fun get(name: String) = m[name]
            override fun put(name: String, value: Long) {
                m[name] = value
            }
            override fun remove(name: String) {
                m.remove(name)
            }
        }
        try {
            pulls(s, server, pin, now, store)
        } finally {
            ListMarks.store = marks
        }
    }

    private fun pulls(s: JSONObject, server: Stand, pin: List<String>, now: Instant, store: Withdrawals.Store) {
        MonsterBusiness.login(s.getString("apiKey"), server, pin, { now }) { server.get(it) }.use { monster ->
            monster.withdrawalState = store
            val first = monster.pull()
            assertTrue(first.withdrawn.isEmpty())
            val state = store.loadWithdrawals(monster.userId)!!
            assertEquals(first.customers.count { it.contact != null }, state.length())
            // pretend the previous pull saw one more mail entry of Anna's
            val anna = first.customers.first { it.ref == "K-1001" }.userId
            state.getJSONObject(anna).getJSONArray("m").put("m9")
            store.saveWithdrawals(monster.userId, state)
            val second = monster.pull(false)
            assertEquals(listOf("$anna m m9 removed"), second.withdrawn.map { "${it.userId} ${it.kind} ${it.id} ${it.reason}" })
            assertEquals(1, second.toJson().getJSONArray("withdrawn").length())
            assertEquals(1, monster.pull(false).withdrawn.size) // not confirmed: it comes again
            monster.confirmRemovals(second)
            assertTrue(monster.pull(false).withdrawn.isEmpty())
        }
    }

    @Test
    fun writeVectors() {
        assumeTrue(System.getenv("MONSTER_WRITE_VECTORS") != null)
        file.parentFile.mkdirs()
        file.writeText(make().toString(2) + "\n")
        check(JSONObject(file.readText()))
    }

    // ------------------------------------------------------------------ making them

    private val random = SecureRandom()
    private fun bytes(n: Int) = ByteArray(n).also { random.nextBytes(it) }
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    /** "f" ignored by the client, "i" a random id, "t" a time in 2100 so the vectors never get too old (§6.3). */
    private fun event(sender: String, vararg pairs: Pair<String, Any?>): JSONObject {
        val e = JSONObject().put("f", sender).put("i", B64.url(bytes(12))).put("t", FAR_FUTURE)
        for ((k, v) in pairs) e.put(k, v ?: JSONObject.NULL)
        return e
    }

    private fun make(): JSONObject {
        val companyId = UUID.randomUUID().toString()
        val annaId = UUID.randomUUID().toString()
        val benId = UUID.randomUUID().toString()
        val malloryId = UUID.randomUUID().toString()
        val ak = bytes(32)
        val company = Identity.fromSeed(bytes(32))
        val anna = Identity.fromSeed(bytes(32))
        val ben = Identity.fromSeed(bytes(32))
        val mallory = Identity.fromSeed(bytes(32))
        val attestation = Identity.fromSeed(bytes(32))

        // 1. the API key
        val keyId = B64.url(bytes(9)) // 12 characters
        val secret = bytes(32)
        val apiKey = "mcm_" + keyId + "." + B64.url(secret)
        val auth = Kdf.hmacSha256(secret, "monster-bkey:auth".toByteArray())
        val wrapKey = Kdf.hmacSha256(secret, "monster-bkey:wrap".toByteArray())
        val wrap = Aead.seal(wrapKey, ak, "monster-bkey:$keyId".toByteArray())
        val identityWrap = company.wrap(ak, companyId)
        val login = JSONObject().put("userid", companyId).put("wrap", B64.enc(wrap)).put("identity", B64.enc(identityWrap))
            .put("publicKey", B64.enc(company.bundle().encoded()))

        // 2. the company's profile (its name goes into the customers' logs)
        val profile = JSONObject().put("n", JSONObject().put("c", "Beispiel GmbH"))
        val profileBlob = Aead.seal(AccountKeys.derive(ak, "profile"), Json.canonical(profile).toByteArray(), Tokens.profileAad(companyId))

        // 3. Anna's card: a mail address the server attested (level 1), a phone, her name
        val salt = B64.enc(bytes(16))
        val mail = "anna.muster@example.org"
        // statements of version 2 name the account whose value was checked (u)
        fun statement(v: Int, t: String, h: String, m: String, l: Int, u: String?) = Json.canonical(JSONObject().put("v", v).put("t", t).put("h", h)
            .put("m", m).put("l", l).put("at", "2026-12-01T09:30:00Z").put("iss", "mycontact.monster").also { if (u != null) it.put("u", u) })
        fun signed(st: String) = B64.enc(attestation.sign("monster-attestation", ByteArray(32), st.toByteArray()))
        val st = statement(2, "mail", Verify.hash("mail", salt, Verify.mailKey(mail)), "mail", 1, annaId)
        val sg = attestation.sign("monster-attestation", ByteArray(32), st.toByteArray())
        // what must count as not verified: the same check as version 1 (no account), and for someone else's account
        val stV1 = statement(1, "mail", Verify.hash("mail", salt, Verify.mailKey(mail)), "mail", 1, null)
        val stOther = statement(2, "mail", Verify.hash("mail", salt, Verify.mailKey(mail)), "mail", 1, malloryId)
        // Anna's name carries Mallory's eID mark (copied) and an old version-1 one: her name stays at 0
        val nameSalt = B64.enc(bytes(16))
        val nameHash = Verify.hash("name", nameSalt, Verify.nameKey("Anna", "Muster"))
        val nameVf = JSONArray()
            .put(JSONObject().put("st", statement(2, "name", nameHash, "de-eid", 2, malloryId)).put("sg", signed(statement(2, "name", nameHash, "de-eid", 2, malloryId))).put("s", nameSalt))
            .put(JSONObject().put("st", statement(1, "name", nameHash, "de-eid", 2, null)).put("sg", signed(statement(1, "name", nameHash, "de-eid", 2, null))).put("s", nameSalt))
        val card = JSONObject()
            .put("n", JSONObject().put("g", "Anna").put("f", "Muster").put("vf", nameVf))
            .put("m", JSONArray().put(JSONObject().put("id", "m1").put("t", "Work").put("a", mail)
                .put("vf", JSONArray().put(JSONObject().put("st", st).put("sg", B64.enc(sg)).put("s", salt)))))
            .put("p", JSONArray().put(JSONObject().put("id", "p1").put("t", "Mobile").put("n", "+49 151 23456789")))
        val view = JSONObject().put("c", card).put("v", 1)
        val viewId = UUID.randomUUID().toString()
        val groupKey = bytes(32)
        val viewBlob = Aead.seal(groupKey, Json.canonical(view).toByteArray(), Tokens.viewAad(UUID.fromString(viewId), 1))
        val mA = UUID.randomUUID().toString()
        val mailboxKey = JSONObject().put("k", B64.enc(groupKey)).put("kv", 1).put("p", viewId)
        val wrappedKey = Box.sealSigned(anna, company.bundle(), "mailbox:$mA", Json.canonical(mailboxKey).toByteArray())

        // 3b. individual mail addresses (PROTOCOL.md §8): customers who shared earlier, whose mail entry m1 is aliased.
        // Their views hold it as {id, t, al: 1}; the address and its maildomain attestation come in their mailbox key's pa.
        val book = UUID.randomUUID().toString()
        fun maildomain(domain: String, u: String, at: String): JSONObject {
            val s = B64.enc(bytes(16))
            val text = Json.canonical(JSONObject().put("v", 2).put("t", "maildomain").put("h", Verify.hash("maildomain", s, domain))
                .put("m", "catchall").put("l", 1).put("at", at).put("iss", "mycontact.monster").put("u", u))
            return JSONObject().put("st", text).put("sg", signed(text)).put("s", s)
        }
        class Sharer(val name: String, val id: String, val identity: Identity, val mailbox: String, val viewId: String, val wrapped: ByteArray,
                     val viewBlob: ByteArray, val inEntry: JSONObject, val customer: JSONObject)
        // fields: type, entry, level answered, status, level now
        fun sharer(name: String, card: JSONObject, pa: ((String) -> JSONObject)?, expected: (JSONObject) -> JSONObject,
                   fields: List<List<Any?>>, id: String = UUID.randomUUID().toString()): Sharer {
            val me = Identity.fromSeed(bytes(32))
            val mailbox = UUID.randomUUID().toString()
            val vid = UUID.randomUUID().toString()
            val gk = bytes(32)
            val blob = Aead.seal(gk, Json.canonical(JSONObject().put("c", card).put("v", 1)).toByteArray(), Tokens.viewAad(UUID.fromString(vid), 1))
            val key = JSONObject().put("k", B64.enc(gk)).put("kv", 1).put("p", vid)
            if (pa != null) key.put("pa", pa(id))
            val wrapped = Box.sealSigned(me, company.bundle(), "mailbox:$mailbox", Json.canonical(key).toByteArray())
            val drOf = JSONObject().put("id", "rq_" + B64.url(bytes(12))).put("ref", "K-" + name)
                .put("f", JSONArray(fields.map { JSONObject().put("t", it[0]).put("e", it[1] ?: JSONObject.NULL).put("l", it[2]).put("s", it[3]) }))
            val since = "2026-12-01T08:00:00Z"
            val inEntry = JSONObject().put("m", mailbox).put("o", id).put("c", since).put("dr", drOf).put("b", JSONArray().put(book))
            val customer = JSONObject().put("userId", id).put("since", since).put("request", drOf.getString("id")).put("ref", "K-" + name)
                .put("fields", JSONArray(fields.map { JSONObject().put("t", it[0]).put("e", it[1] ?: JSONObject.NULL).put("l", it[2]).put("s", it[3]).put("verified", it[4]) }))
                .put("contact", expected(JSONObject(card.toString())))
            return Sharer(name, id, me, mailbox, vid, wrapped, blob, inEntry, customer)
        }
        fun aliasCard(given: String) = JSONObject().put("n", JSONObject().put("g", given).put("f", "Beispiel"))
            .put("m", JSONArray().put(JSONObject().put("id", "m1").put("t", "Work").put("al", 1)))
        fun aliasPa(address: String, att: JSONObject) = JSONObject().put("m1", JSONObject().put("a", address).put("vf", JSONArray().put(att)))
        fun filled(address: String, att: JSONObject): (JSONObject) -> JSONObject = { c ->
            c.getJSONArray("m").getJSONObject(0).put("a", address).put("vf", JSONArray().put(att)); c
        }
        val mailFields = listOf(listOf<Any?>("name", "n", 0, "ok", 0))
        val clara = run {
            val address = "beispiel-gmbh.k7q2m9ab@clara.example"
            val id = UUID.randomUUID().toString()
            val att = maildomain("clara.example", id, "2026-11-13T09:30:00Z")
            sharer("clara", aliasCard("Clara"), { aliasPa(address, att) }, filled(address, att),
                mailFields + listOf(listOf("mail", "m1", 1, "ok", 1)), id)
        }
        // the statement is more than 366 days old at the scenario's now: level 0, the address is still shown
        val doraAddress = "beispiel-gmbh.x3vw8pqa@dora.example"
        val doraId = UUID.randomUUID().toString()
        val doraAtt = maildomain("dora.example", doraId, "2025-11-01T09:30:00Z")
        val dora = sharer("dora", aliasCard("Dora"), { aliasPa(doraAddress, doraAtt) }, filled(doraAddress, doraAtt),
            mailFields + listOf(listOf("mail", "m1", 1, "ok", 0)), doraId)
        // the statement names Mallory's account: level 0
        val emilAddress = "beispiel-gmbh.q4rt7wzb@emil.example"
        val emilAtt = maildomain("emil.example", malloryId, "2026-11-13T09:30:00Z")
        val emil = sharer("emil", aliasCard("Emil"), { aliasPa(emilAddress, emilAtt) }, filled(emilAddress, emilAtt),
            mailFields + listOf(listOf("mail", "m1", 1, "ok", 0)))
        // an aliased entry, but no pa in the mailbox key (the customer's client has not re-boxed it yet): left out
        val fritzCard = aliasCard("Fritz")
        fritzCard.getJSONArray("m").put(JSONObject().put("id", "m2").put("t", "Home").put("a", "fritz@example.net"))
        val fritz = sharer("fritz", fritzCard, null, { c -> c.put("m", JSONArray().put(c.getJSONArray("m").getJSONObject(1))) },
            mailFields + listOf(listOf("mail", "m1", 1, "ok", 0), listOf("mail", "m2", 0, "ok", 0)))
        val sharers = listOf(clara, dora, emil, fritz)

        // 4. the list as it was: Ben shared earlier, his key pinned; the customers of 3b; one address book
        val mB = UUID.randomUUID().toString()
        val benDr = JSONObject().put("id", "rq_" + B64.url(bytes(12))).put("ref", "K-1002")
            .put("f", JSONArray().put(JSONObject().put("t", "name").put("e", "n").put("l", 0).put("s", "ok")))
        val listBefore = JSONObject()
            .put("in", JSONArray().put(JSONObject().put("m", mB).put("o", benId).put("c", "2026-11-02T08:00:00Z").put("dr", benDr).put("b", JSONArray().put(book)))
                .also { a -> sharers.forEach { a.put(it.inEntry) } })
            .put("out", JSONArray()).put("req", JSONArray()).put("sent", JSONArray()).put("inv", JSONArray())
            .put("fps", JSONObject().put(benId, B64.url(ben.bundle().fingerprint()))
                .also { f -> sharers.forEach { f.put(it.id, B64.url(it.identity.bundle().fingerprint())) } })
            .put("ab", JSONArray().put(JSONObject().put("id", book).put("n", "Personal").put("auto", true)))
            .put("tg", JSONObject()).put("abv", 1).put("lv", 6).put("ev", JSONObject())
            .put("x-web", JSONObject().put("kept", "fields a company client does not know stay as they are"))
        val listBlob = Aead.seal(AccountKeys.derive(ak, "connections"), Json.canonical(listBefore).toByteArray(), Tokens.listAad(companyId))

        // 5. the inbox: a forgery, Anna's answer, the same answer again, Ben leaving
        val requestId = "rq_" + B64.url(bytes(12))
        val dr = JSONObject().put("id", requestId).put("ref", "K-1001").put("f", JSONArray()
            .put(JSONObject().put("t", "name").put("e", "n").put("l", 0).put("s", "ok"))
            .put(JSONObject().put("t", "mail").put("e", "m1").put("l", 1).put("s", "ok"))
            .put(JSONObject().put("t", "phone").put("e", JSONObject.NULL).put("l", 0).put("s", "declined")))
        val shared = event(annaId, "type" to "shared", "m" to mA, "o" to annaId, "c" to "2026-12-13T10:15:00Z", "dr" to dr)
        val forged = event(annaId, "type" to "shared", "m" to UUID.randomUUID().toString(), "o" to annaId, "c" to "2026-12-13T10:16:00Z")
        val removed = event(benId, "type" to "removed", "m" to mB)
        val inboxContext = "inbox:$companyId"
        fun box(from: Identity, e: JSONObject) = B64.enc(Box.sealSigned(from, company.bundle(), inboxContext, Json.canonical(e).toByteArray()))
        val sharedBox = box(anna, shared)
        val inbox = JSONArray()
            .put(JSONObject().put("id", UUID.randomUUID().toString()).put("data", box(mallory, forged)))
            .put(JSONObject().put("id", UUID.randomUUID().toString()).put("data", sharedBox))
            .put(JSONObject().put("id", UUID.randomUUID().toString()).put("data", sharedBox))
            .put(JSONObject().put("id", UUID.randomUUID().toString()).put("data", box(ben, removed)))

        // 6. the confirmation the company writes into Ben's log (sealed by the client: any box opens)
        val consentName = JSONObject().put("n", profile.getJSONObject("n"))
        val consentBox = Box.seal(ben.bundle(), "consent:$benId", Json.canonical(consentName).toByteArray())

        // 7. a webhook call
        val hookSecret = B64.url(bytes(24))
        val hookBody = """{"type":"update","at":"2026-12-13T10:15:02Z"}"""
        val hookSig = hex(Kdf.hmacSha256(hookSecret.toByteArray(), hookBody.toByteArray()))

        val bundles = JSONObject().put(annaId, B64.enc(anna.bundle().encoded())).put(benId, B64.enc(ben.bundle().encoded()))
            .put(malloryId, B64.enc(mallory.bundle().encoded()))
        for (x in sharers) bundles.put(x.id, B64.enc(x.identity.bundle().encoded()))
        val verifyKey = JSONObject().put("bundle", B64.enc(attestation.bundle().encoded())).put("fp", B64.enc(attestation.bundle().fingerprint()))

        val o = JSONObject()
        o.put("withdrawn", JSONObject(WITHDRAWN))
        // the keyed cases carry no keys of the scenario: kept as they are (made once with the Python port)
        if (file.exists()) JSONObject(file.readText()).optJSONObject("withdrawnKeyed")?.let { o.put("withdrawnKeyed", it) }
        o.put("about", "Test vectors of monster-business/PROTOCOL.md, version 1.3 (attestation statements of version 2, individual mail addresses, withdrawn values). All keys are random and belong to nobody. " +
            "Binary values: base64 (standard, with padding) unless the name ends in Hex or Url (base64url without padding).")
        o.put("by", "monster-business " + MonsterBusiness.VERSION)
        o.put("ids", JSONObject().put("company", companyId).put("anna", annaId).put("ben", benId).put("mallory", malloryId)
            .also { i -> sharers.forEach { i.put(it.name, it.id) } })
        o.put("apiKey", JSONObject().put("key", apiKey).put("id", keyId).put("secretUrl", B64.url(secret))
            .put("authHex", hex(auth)).put("wrapKeyHex", hex(wrapKey)).put("loginBody", JSONObject().put("key", keyId + "." + B64.enc(auth))))
        o.put("login", JSONObject().put("response", login).put("wrapAad", "monster-bkey:$keyId").put("accountKeyHex", hex(ak))
            .put("identityAad", "monster-identity:$companyId").put("identityKeyHex", hex(AccountKeys.derive(ak, "identity")))
            .put("identitySeedHex", hex(company.seed()))
            .put("xwingSeedHex", hex(Kdf.hkdf(company.seed(), "monster-xwing-v1")))
            .put("ed25519SeedHex", hex(Kdf.hkdf(company.seed(), "monster-ed25519-v1")))
            .put("mldsaSeedHex", hex(Kdf.hkdf(company.seed(), "monster-mldsa65-v1")))
            .put("fingerprintHex", hex(company.bundle().fingerprint())).put("fingerprintUrl", B64.url(company.bundle().fingerprint())))
        o.put("derived", JSONObject().put("connectionsHex", hex(AccountKeys.derive(ak, "connections"))).put("profileHex", hex(AccountKeys.derive(ak, "profile"))))
        o.put("profile", JSONObject().put("data", B64.enc(profileBlob)).put("aad", "monster-profile:$companyId").put("plaintext", Json.canonical(profile)))
        o.put("list", JSONObject().put("data", B64.enc(listBlob)).put("aad", "monster-list:$companyId").put("plaintext", Json.canonical(listBefore)))
        o.put("inboxEvent", JSONObject().put("context", inboxContext).put("data", sharedBox).put("senderFingerprintHex", hex(anna.bundle().fingerprint()))
            .put("signatureFrameHex", hex(frame(inboxContext, company.bundle().fingerprint(), Json.canonical(shared).toByteArray())))
            .put("plaintext", Json.canonical(shared)))
        o.put("mailboxKey", JSONObject().put("context", "mailbox:$mA").put("data", B64.enc(wrappedKey))
            .put("senderFingerprintHex", hex(anna.bundle().fingerprint())).put("plaintext", Json.canonical(mailboxKey)))
        o.put("view", JSONObject().put("id", viewId).put("keyVersion", 1).put("aadHex", hex(Tokens.viewAad(UUID.fromString(viewId), 1)))
            .put("data", B64.enc(viewBlob)).put("plaintext", Json.canonical(view)))
        o.put("attestation", JSONObject().put("key", verifyKey).put("type", "mail").put("value", mail).put("matchKey", Verify.mailKey(mail))
            .put("st", st).put("sg", B64.enc(sg)).put("s", salt).put("h", Verify.hash("mail", salt, Verify.mailKey(mail)))
            .put("user", annaId).put("level", 1)
            .put("notAccepted", JSONArray()
                .put(JSONObject().put("st", st).put("sg", B64.enc(sg)).put("s", salt).put("user", malloryId)
                    .put("why", "a valid statement about Anna, on Mallory's card: u is not the account: level 0"))
                .put(JSONObject().put("st", stOther).put("sg", signed(stOther)).put("s", salt).put("user", annaId)
                    .put("why", "a valid statement about Mallory's account, copied onto Anna's card: level 0"))
                .put(JSONObject().put("st", stV1).put("sg", signed(stV1)).put("s", salt).put("user", annaId)
                    .put("why", "version 1 (no account in it): no longer accepted: level 0")))
            .put("norm", JSONArray()
                .put(JSONArray().put("Müllerstr. 5").put(Verify.norm("Müllerstr. 5")))
                .put(JSONArray().put("Ｓｃｈöne Grüße").put(Verify.norm("Ｓｃｈöne Grüße")))
                .put(JSONArray().put("José-María").put(Verify.norm("José-María"))))
            .put("maildomain", JSONObject().put("type", "maildomain").put("value", "beispiel-gmbh.k7q2m9ab@clara.example").put("matchKey", "clara.example")
                .put("now", NOW).put("user", clara.id).put("level", 1)
                .put("attestation", clara.customer.getJSONObject("contact").getJSONArray("m").getJSONObject(0).getJSONArray("vf").getJSONObject(0))
                .put("notAccepted", JSONArray()
                    .put(JSONObject().put("value", doraAddress).put("user", doraId).put("attestation", doraAtt)
                        .put("why", "issued more than 366 days before now: level 0"))
                    .put(JSONObject().put("value", emilAddress).put("user", emil.id).put("attestation", emilAtt)
                        .put("why", "a valid statement about Mallory's account, on Emil's address: level 0"))
                    .put(JSONObject().put("value", "beispiel-gmbh.k7q2m9ab@other.example").put("user", clara.id)
                        .put("attestation", clara.customer.getJSONObject("contact").getJSONArray("m").getJSONObject(0).getJSONArray("vf").getJSONObject(0))
                        .put("why", "Clara's statement on an address at another domain: level 0")))
                .put("matchKeys", JSONArray()
                    .put(JSONArray().put(" Beispiel.K7Q2M9AB@Clara.Example ").put("clara.example"))
                    .put(JSONArray().put("a@b@Sub.Example.ORG").put("sub.example.org"))
                    .put(JSONArray().put("anna@ example.org ").put("example.org"))
                    .put(JSONArray().put("no-at-sign.example.org").put(JSONObject.NULL)))))
        o.put("consentName", JSONObject().put("context", "consent:$benId").put("recipientSeedHex", hex(ben.seed())).put("data", B64.enc(consentBox))
            .put("plaintext", Json.canonical(consentName)))
        o.put("webhook", JSONObject().put("secret", hookSecret).put("body", hookBody).put("signature", hookSig))
        o.put("negative", JSONObject()
            .put("forgedInboxEvent", JSONObject().put("data", inbox.getJSONObject(0).getString("data")).put("claimedSender", annaId)
                .put("why", "opens, but is signed by Mallory's key, not by the key of f (Anna): drop it"))
            .put("wrongContext", JSONObject().put("context", "mailbox:" + UUID.randomUUID()).put("data", B64.enc(wrappedKey))
                .put("why", "a mailbox key moved to another mailbox: does not open"))
            .put("wrongKeyVersion", JSONObject().put("aadHex", hex(Tokens.viewAad(UUID.fromString(viewId), 2))).put("data", B64.enc(viewBlob))
                .put("why", "the view under another key version's AAD: does not open"))
            .put("webhook", JSONObject().put("body", hookBody.replace("update", "inbox")).put("signature", hookSig)
                .put("why", "body changed after signing")))

        // the whole pull: a stand-in server holds this state; what the client must end with
        val annaIn = JSONObject().put("m", mA).put("o", annaId).put("c", "2026-12-13T10:15:00Z").put("dr", dr).put("b", JSONArray().put(book))
        val customer = JSONObject().put("userId", annaId).put("since", "2026-12-13T10:15:00Z").put("request", requestId).put("ref", "K-1001")
            .put("fields", JSONArray()
                .put(JSONObject().put("t", "name").put("e", "n").put("l", 0).put("s", "ok").put("verified", 0))
                .put(JSONObject().put("t", "mail").put("e", "m1").put("l", 1).put("s", "ok").put("verified", 1))
                .put(JSONObject().put("t", "phone").put("e", JSONObject.NULL).put("l", 0).put("s", "declined").put("verified", 0)))
            .put("contact", card)
        o.put("scenario", JSONObject()
            .put("apiKey", apiKey)
            .put("now", NOW)
            .put("server", JSONObject()
                .put("login", login)
                .put("accountData", JSONObject().put("data", B64.enc(profileBlob)).put("photo", JSONObject.NULL).put("version", 1))
                .put("list", JSONObject().put("data", B64.enc(listBlob)).put("version", 3))
                .put("inbox", inbox)
                .put("keys", bundles)
                .put("mailboxes", JSONObject().put(mA, JSONObject().put("mailbox", mA).put("wrappedKey", B64.enc(wrappedKey))
                    .put("keyVersion", 1).put("viewVersion", 1).put("updated", "2026-12-13T10:15:01Z"))
                    .also { mb -> sharers.forEach { mb.put(it.mailbox, JSONObject().put("mailbox", it.mailbox).put("wrappedKey", B64.enc(it.wrapped))
                        .put("keyVersion", 1).put("viewVersion", 1).put("updated", "2026-12-01T08:00:01Z")) } })
                .put("views", JSONObject().put(viewId, JSONObject().put("data", B64.enc(viewBlob)).put("keyVersion", 1).put("version", 1))
                    .also { vs -> sharers.forEach { vs.put(it.viewId, JSONObject().put("data", B64.enc(it.viewBlob)).put("keyVersion", 1).put("version", 1)) } })
                .put("verifyKey", verifyKey)
                .put("requests", JSONObject().put(requestId, JSONObject().put("request", JSONObject().put("u", companyId)))))
            .put("expect", JSONObject()
                .put("pull", JSONObject().put("customers", JSONArray().also { a -> sharers.forEach { a.put(it.customer) } }.put(customer))
                    .put("removed", JSONArray().put(JSONObject().put("userId", benId).put("ref", "K-1002"))))
                .put("consent", JSONArray().put(JSONObject().put("user", benId).put("counterpart", companyId).put("action", "notice_seen")
                    .put("name", consentName)))
                .put("inboxApplied", JSONArray(Json.objects(inbox).map { it.getString("id") }))
                .put("list", JSONObject().put("in", JSONArray().also { a -> sharers.forEach { a.put(it.inEntry) } }.put(annaIn)).put("nts", JSONArray())
                    .put("fps", JSONObject().put(benId, B64.url(ben.bundle().fingerprint())).put(annaId, B64.url(anna.bundle().fingerprint()))
                        .also { f -> sharers.forEach { f.put(it.id, B64.url(it.identity.bundle().fingerprint())) } })
                    .put("ev", JSONArray().put(shared.getString("i")).put(removed.getString("i")))
                    .put("x-web", listBefore.getJSONObject("x-web")))))
        return o
    }

    private fun frame(context: String, recipientFp: ByteArray, message: ByteArray): ByteArray {
        val ctx = context.toByteArray(Charsets.US_ASCII)
        return "monster-sig-v1".toByteArray() + byteArrayOf((ctx.size shr 8).toByte(), ctx.size.toByte()) + ctx + recipientFp + message
    }

    // ------------------------------------------------------------------ checking them

    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun json(b: ByteArray) = JSONObject(String(b, Charsets.UTF_8))

    private fun check(v: JSONObject) {
        val ids = v.getJSONObject("ids")
        val companyId = ids.getString("company")

        // API key and login
        val k = v.getJSONObject("apiKey")
        val secret = B64.fromUrl(k.getString("secretUrl"))
        assertEquals("mcm_" + k.getString("id") + "." + k.getString("secretUrl"), k.getString("key"))
        assertEquals(k.getString("authHex"), hex(Kdf.hmacSha256(secret, "monster-bkey:auth".toByteArray())))
        assertEquals(k.getString("wrapKeyHex"), hex(Kdf.hmacSha256(secret, "monster-bkey:wrap".toByteArray())))
        assertEquals(k.getString("id") + "." + B64.enc(unhex(k.getString("authHex"))), k.getJSONObject("loginBody").getString("key"))
        val l = v.getJSONObject("login")
        val r = l.getJSONObject("response")
        val ak = Aead.open(unhex(k.getString("wrapKeyHex")), B64.dec(r.getString("wrap")), l.getString("wrapAad").toByteArray())
        assertEquals(l.getString("accountKeyHex"), hex(ak))
        assertEquals(l.getString("identityKeyHex"), hex(AccountKeys.derive(ak, "identity")))
        val identity = Identity.unwrap(B64.dec(r.getString("identity")), ak, companyId)
        assertEquals(l.getString("identitySeedHex"), hex(identity.seed()))
        assertEquals(l.getString("xwingSeedHex"), hex(Kdf.hkdf(identity.seed(), "monster-xwing-v1")))
        assertEquals(l.getString("ed25519SeedHex"), hex(Kdf.hkdf(identity.seed(), "monster-ed25519-v1")))
        assertEquals(l.getString("mldsaSeedHex"), hex(Kdf.hkdf(identity.seed(), "monster-mldsa65-v1")))
        assertEquals(r.getString("publicKey"), B64.enc(identity.bundle().encoded()))
        assertEquals(l.getString("fingerprintHex"), hex(identity.bundle().fingerprint()))
        assertEquals(l.getString("fingerprintUrl"), B64.url(identity.bundle().fingerprint()))
        val d = v.getJSONObject("derived")
        assertEquals(d.getString("connectionsHex"), hex(AccountKeys.derive(ak, "connections")))
        assertEquals(d.getString("profileHex"), hex(AccountKeys.derive(ak, "profile")))

        // the blobs
        val p = v.getJSONObject("profile")
        assertEquals(p.getString("plaintext"), String(Aead.open(AccountKeys.derive(ak, "profile"), B64.dec(p.getString("data")), p.getString("aad").toByteArray())))
        val li = v.getJSONObject("list")
        assertEquals(li.getString("plaintext"), String(Aead.open(AccountKeys.derive(ak, "connections"), B64.dec(li.getString("data")), li.getString("aad").toByteArray())))
        val keys = v.getJSONObject("scenario").getJSONObject("server").getJSONObject("keys")
        val annaBundle = Identity.PublicBundle(B64.dec(keys.getString(ids.getString("anna"))))
        val ie = v.getJSONObject("inboxEvent")
        val opened = Box.open(identity, ie.getString("context"), B64.dec(ie.getString("data")))
        assertEquals(ie.getString("senderFingerprintHex"), hex(opened.senderFingerprint()))
        assertEquals(ie.getString("plaintext"), String(opened.verifiedBy(annaBundle, ie.getString("context"), identity.bundle().fingerprint())))
        assertArrayEquals(unhex(ie.getString("signatureFrameHex")), frame(ie.getString("context"), identity.bundle().fingerprint(), opened.plaintext()))
        val mk = v.getJSONObject("mailboxKey")
        val key = Box.open(identity, mk.getString("context"), B64.dec(mk.getString("data")))
        assertEquals(mk.getString("plaintext"), String(key.verifiedBy(annaBundle, mk.getString("context"), identity.bundle().fingerprint())))
        val vw = v.getJSONObject("view")
        val groupKey = B64.dec(json(key.plaintext()).getString("k"))
        assertEquals(vw.getString("aadHex"), hex(Tokens.viewAad(UUID.fromString(vw.getString("id")), vw.getInt("keyVersion"))))
        assertEquals(vw.getString("plaintext"), String(Aead.open(groupKey, B64.dec(vw.getString("data")), unhex(vw.getString("aadHex")))))
        val a = v.getJSONObject("attestation")
        val attKey = Identity.PublicBundle(B64.dec(a.getJSONObject("key").getString("bundle")))
        assertEquals(a.getJSONObject("key").getString("fp"), B64.enc(attKey.fingerprint()))
        assertEquals(a.getString("matchKey"), Verify.mailKey(a.getString("value")))
        assertEquals(a.getString("h"), Verify.hash(a.getString("type"), a.getString("s"), a.getString("matchKey")))
        assertEquals(a.getString("h"), JSONObject(a.getString("st")).getString("h"))
        assertTrue(attKey.verify("monster-attestation", ByteArray(32), a.getString("st").toByteArray(), B64.dec(a.getString("sg"))))
        val st = JSONObject(a.getString("st"))
        assertEquals(2, st.getInt("v"))
        assertEquals(a.getString("user"), st.getString("u"))
        val keyJson = a.getJSONObject("key").toString().toByteArray()
        val pinned = Attestations({ keyJson }, listOf(a.getJSONObject("key").getString("fp")))
        fun entry(x: JSONObject) = JSONObject().put("a", a.getString("value"))
            .put("vf", JSONArray().put(JSONObject().put("st", x.getString("st")).put("sg", x.getString("sg")).put("s", x.getString("s"))))
        assertEquals(a.getInt("level"), pinned.level("mail", entry(a), a.getString("user")))
        for (x in Json.objects(a.getJSONArray("notAccepted"))) assertEquals(x.getString("why"), 0, pinned.level("mail", entry(x), x.getString("user")))
        // a key that is not pinned: nothing is verified, even with the fingerprint the same answer gives
        assertEquals(0, Attestations({ keyJson }, listOf(Attestations.PRODUCTION_FP)).level("mail", entry(a), a.getString("user")))
        // maildomain (individual addresses): the domain is the match key; a year after at it no longer holds
        val md = a.getJSONObject("maildomain")
        val atNow = Attestations({ keyJson }, listOf(a.getJSONObject("key").getString("fp")), { Instant.parse(md.getString("now")) })
        for (pair in (0 until md.getJSONArray("matchKeys").length()).map { md.getJSONArray("matchKeys").getJSONArray(it) }) {
            assertEquals(pair.opt(1).takeIf { it != JSONObject.NULL }, Attestations.domainKey(pair.getString(0)))
        }
        assertEquals(md.getString("matchKey"), Attestations.domainKey(md.getString("value")))
        fun mdEntry(value: String, x: JSONObject) = JSONObject().put("a", value).put("vf", JSONArray().put(x))
        val mdSt = JSONObject(md.getJSONObject("attestation").getString("st"))
        assertEquals(md.getString("user"), mdSt.getString("u"))
        assertEquals(mdSt.getString("h"), Verify.hash("maildomain", md.getJSONObject("attestation").getString("s"), md.getString("matchKey")))
        assertEquals(md.getInt("level"), atNow.level("mail", mdEntry(md.getString("value"), md.getJSONObject("attestation")), md.getString("user")))
        // not for a field of another type, and a maildomain statement does not count as a mail statement's own type
        assertEquals(0, atNow.level("name", mdEntry(md.getString("value"), md.getJSONObject("attestation")), md.getString("user")))
        for (x in Json.objects(md.getJSONArray("notAccepted"))) {
            assertEquals(x.getString("why"), 0, atNow.level("mail", mdEntry(x.getString("value"), x.getJSONObject("attestation")), x.getString("user")))
        }
        // the same statement, a year and more later
        val later = Attestations({ keyJson }, listOf(a.getJSONObject("key").getString("fp")), { Instant.parse(md.getString("now")).plus(Duration.ofDays(366)) })
        assertEquals(0, later.level("mail", mdEntry(md.getString("value"), md.getJSONObject("attestation")), md.getString("user")))
        val norms = a.getJSONArray("norm")
        for (n in (0 until norms.length()).map { norms.getJSONArray(it) }) assertEquals(n.getString(1), Verify.norm(n.getString(0)))
        val cn = v.getJSONObject("consentName")
        val benSelf = Identity.fromSeed(unhex(cn.getString("recipientSeedHex")))
        val consent = Box.open(benSelf, cn.getString("context"), B64.dec(cn.getString("data")))
        assertFalse(consent.signed())
        assertEquals(cn.getString("plaintext"), String(consent.plaintext()))
        val w = v.getJSONObject("webhook")
        assertEquals(w.getString("signature"), hex(Kdf.hmacSha256(w.getString("secret").toByteArray(), w.getString("body").toByteArray())))
        assertTrue(Webhooks.verify(w.getString("secret"), w.getString("body").toByteArray(), w.getString("signature"), Duration.ofDays(365L * 100)))

        // what must fail
        val n = v.getJSONObject("negative")
        val forged = Box.open(identity, ie.getString("context"), B64.dec(n.getJSONObject("forgedInboxEvent").getString("data")))
        assertFalse(runCatching { forged.verifiedBy(annaBundle, ie.getString("context"), identity.bundle().fingerprint()) }.isSuccess)
        assertFalse(runCatching { Box.open(identity, n.getJSONObject("wrongContext").getString("context"), B64.dec(n.getJSONObject("wrongContext").getString("data"))) }.isSuccess)
        val wk = n.getJSONObject("wrongKeyVersion")
        assertFalse(runCatching { Aead.open(groupKey, B64.dec(wk.getString("data")), unhex(wk.getString("aadHex"))) }.isSuccess)
        val nw = n.getJSONObject("webhook")
        assertFalse(Webhooks.verify(w.getString("secret"), nw.getString("body").toByteArray(), nw.getString("signature"), Duration.ofDays(365L * 100)))

        checkScenario(v.getJSONObject("scenario"), ids)
    }

    /** One pull of the library against a stand-in server with the scenario's state. */
    private fun checkScenario(s: JSONObject, ids: JSONObject) {
        val server = Stand(s.getJSONObject("server"))
        val pin = listOf(s.getJSONObject("server").getJSONObject("verifyKey").getString("fp"))
        val now = Instant.parse(s.getString("now"))
        val pull = MonsterBusiness.login(s.getString("apiKey"), server, pin, { now }) { server.get(it) }.use { it.pull() }.toJson()
        val e = s.getJSONObject("expect")
        val want = e.getJSONObject("pull")
        assertEquals(Json.canonical(want.getJSONArray("customers")), Json.canonical(pull.getJSONArray("customers")))
        val removed = Json.objects(pull.getJSONArray("removed")).map { JSONObject().put("userId", it.get("userId")).put("ref", it.get("ref")) }
        assertEquals(Json.canonical(want.getJSONArray("removed")), Json.canonical(JSONArray(removed)))
        assertEquals(0, pull.getJSONArray("withdrawn").length()) // a first pull: nothing to compare with (§8.1)

        // the consent entry, its name box opened with the customer's key (given by the vectors only)
        val consent = Json.objects(e.getJSONArray("consent"))
        assertEquals(consent.size, server.consents.size)
        for ((wanted, got) in consent.zip(server.consents)) {
            for (f in listOf("user", "counterpart", "action")) assertEquals(wanted.getString(f), got.getString(f))
        }
        assertEquals(Json.strings(e.getJSONArray("inboxApplied")).sorted(), server.applied.sorted())
        assertTrue(server.inbox.isEmpty())

        // the list written back: the parts a company client keeps, and what it must not touch
        val ak = server.accountKey(s.getString("apiKey"))
        val list = JSONObject(String(Aead.open(AccountKeys.derive(ak, "connections"), B64.dec(server.listData), Tokens.listAad(ids.getString("company")))))
        val wl = e.getJSONObject("list")
        assertEquals(Json.canonical(wl.getJSONArray("in")), Json.canonical(list.getJSONArray("in")))
        assertEquals(Json.canonical(wl.getJSONArray("nts")), Json.canonical(list.optJSONArray("nts") ?: JSONArray()))
        assertEquals(Json.canonical(wl.getJSONObject("fps")), Json.canonical(list.getJSONObject("fps")))
        assertEquals(Json.strings(wl.getJSONArray("ev")).sorted(), list.getJSONObject("ev").keys().asSequence().toList().sorted())
        assertEquals(Json.canonical(wl.getJSONObject("x-web")), Json.canonical(list.getJSONObject("x-web")))
        assertTrue(list.getLong("lv") > 6)
    }

    /** The stand-in server of PROTOCOL.md §9: the routes a company client calls, with compare-and-set on the list. */
    private class Stand(state: JSONObject) : Transport {
        private val login = state.getJSONObject("login")
        private val accountData = state.getJSONObject("accountData")
        var listData: String = state.getJSONObject("list").getString("data")
        private var listVersion = state.getJSONObject("list").getLong("version")
        val inbox = Json.objects(state.getJSONArray("inbox")).toMutableList()
        private val keys = state.getJSONObject("keys")
        private val mailboxes = state.getJSONObject("mailboxes")
        private val views = state.getJSONObject("views")
        private val verifyKey = state.getJSONObject("verifyKey")
        private val requests: JSONObject? = state.optJSONObject("requests")
        val consents = mutableListOf<JSONObject>()
        val applied = mutableListOf<String>()

        fun accountKey(apiKey: String): ByteArray {
            val secret = B64.fromUrl(apiKey.substringAfter('.'))
            val id = apiKey.removePrefix("mcm_").substringBefore('.')
            return Aead.open(Kdf.hmacSha256(secret, "monster-bkey:wrap".toByteArray()), B64.dec(login.getString("wrap")), "monster-bkey:$id".toByteArray())
        }

        fun get(path: String): ByteArray {
            // whose data request it is (PROTOCOL.md §5.3): the public route, 404 for one the server does not know
            if (path.startsWith("/api/business/request?id=")) {
                return (requests?.optJSONObject(path.substringAfter("=")) ?: throw ApiException(404, "data_request_not_found")).toString().toByteArray()
            }
            assertEquals("/api/verify/key", path)
            return verifyKey.toString().toByteArray()
        }

        override fun post(path: String, body: JSONObject): JSONObject = when (path) {
            "/api/b/v1/login" -> login
            "/api/account/logout" -> JSONObject()
            "/api/v2/account/data" -> accountData
            "/api/v2/list/get" -> JSONObject().put("data", listData).put("version", listVersion).put("inbox", JSONArray(inbox))
            "/api/v2/list/put" -> if (body.getLong("version") != listVersion) {
                JSONObject().put("rc", 5).put("version", listVersion)
            } else {
                listData = body.getString("data")
                listVersion++
                val done = Json.strings(body.optJSONArray("applied")).toSet()
                inbox.removeAll { it.getString("id") in done }
                applied.addAll(done)
                JSONObject().put("rc", 0).put("version", listVersion)
            }
            "/api/v2/keys" -> {
                val found = JSONObject()
                for (id in Json.strings(body.getJSONArray("ids"))) keys.optString(id).takeIf { it.isNotEmpty() }?.let { found.put(id, it) }
                JSONObject().put("keys", found).put("rot", JSONObject()).put("gone", JSONArray())
            }
            "/api/v2/sync" -> {
                val wanted = Json.objects(body.getJSONArray("mailboxes")).map { it.getString("m") }
                JSONObject().put("upserts", JSONArray(wanted.mapNotNull { mailboxes.optJSONObject(it) })).put("deletes", JSONArray())
                    .put("retry", JSONArray()).put("cursor", "c1").put("full", true)
            }
            "/api/v2/views/read" -> {
                val out = JSONObject()
                for (id in Json.strings(body.getJSONArray("ids"))) views.optJSONObject(id)?.let { out.put(id, it) }
                JSONObject().put("views", out)
            }
            "/api/v2/consent/add" -> {
                consents.add(body)
                JSONObject()
            }
            else -> throw AssertionError("not a route of a company client: $path")
        }
    }

    private companion object {
        const val FAR_FUTURE = 4102444800000L // 2100-01-01
        /** The time the scenario's attestations are checked at (their age, PROTOCOL.md §6). */
        const val NOW = "2026-12-13T12:00:00Z"

        /** The withdrawn section (PROTOCOL.md §8.1): written by hand, no keys in it. */
        const val WITHDRAWN = """
{"about": "Withdrawn values (PROTOCOL.md §8.1): the state the previous pull left (previous, null: none) and this pull's result (current), the withdrawn values to report (expect, in this order) and the state to keep (next).", "cases": [
  {"name": "entry removed", "why": "m2 and p1 were taken out of the company's view; a1 changed its value (an update, not a withdrawal); the declined phone field is covered by p1", "previous": {"cust-1": {"m": ["m1", "m2"], "p": ["p1"], "a": ["a1"], "e": ["e1"], "n": ["g", "f"]}}, "current": {"at": "2026-12-13T12:00:00.000Z", "customers": [{"userId": "cust-1", "since": "2026-12-01T08:00:00Z", "request": "rq_withdrawn", "ref": "K-cust-1", "fields": [{"t": "mail", "e": "m1", "l": 0, "s": "ok", "verified": 0}, {"t": "phone", "e": null, "l": 0, "s": "declined", "verified": 0}], "contact": {"n": {"g": "Anna", "f": "Muster"}, "m": [{"id": "m1", "t": "Work", "a": "anna@example.org"}], "p": [], "a": [{"id": "a1", "t": "Home", "s": "Neue Str. 2", "pc": "10115", "c": "Berlin", "co": "DE"}], "e": [{"id": "e1", "t": "Birthday", "d": "1990-04-01"}]}}], "removed": []}, "expect": [{"userId": "cust-1", "kind": "m", "id": "m2", "reason": "removed", "at": "2026-12-13T12:00:00.000Z"}, {"userId": "cust-1", "kind": "p", "id": "p1", "reason": "removed", "at": "2026-12-13T12:00:00.000Z"}], "next": {"cust-1": {"m": ["m1"], "a": ["a1"], "e": ["e1"], "n": ["g", "f"], "v": {"m": {"m1": "54a5816330e49cad"}, "a": {"a1": "94dfe4ca18ab9b82"}, "e": {"e1": "c764b212d667fdb5"}, "n": {"g": "df30276193104d92", "f": "9f0ef2d2d99fdbee"}}, "y": ["e1"]}}},
  {"name": "name part removed", "why": "the family name is now empty and the company part is gone; the middle name is new (not a withdrawal)", "previous": {"cust-2": {"m": ["m1"], "n": ["g", "f", "c"]}}, "current": {"at": "2026-12-13T12:00:00.000Z", "customers": [{"userId": "cust-2", "since": "2026-12-01T08:00:00Z", "request": "rq_withdrawn", "ref": "K-cust-2", "fields": [], "contact": {"n": {"g": "Ben", "f": "", "m": "Karl"}, "m": [{"id": "m1", "t": "Home", "a": "ben@example.org"}]}}], "removed": []}, "expect": [{"userId": "cust-2", "kind": "n", "id": "f", "reason": "removed", "at": "2026-12-13T12:00:00.000Z"}, {"userId": "cust-2", "kind": "n", "id": "c", "reason": "removed", "at": "2026-12-13T12:00:00.000Z"}], "next": {"cust-2": {"m": ["m1"], "n": ["g", "m"], "v": {"m": {"m1": "07ed8babc7dd4023"}, "n": {"g": "ef2998e8875afe04", "m": "06a744bba59d4c70"}}}}},
  {"name": "individual address replaced", "why": "m1 (al: 1) got a new individual address: the old one is withdrawn; m2 kept its address; m4 (al: 1) was removed: reported by its id", "previous": {"cust-3": {"m": ["m1", "m2", "m3", "m4"], "al": {"m1": "beispiel-gmbh.k7q2m9ab@example.org", "m2": "beispiel-gmbh.zz11aa22@example.net", "m4": "beispiel-gmbh.q9w8e7r6@example.org"}}}, "current": {"at": "2026-12-13T12:00:00.000Z", "customers": [{"userId": "cust-3", "since": "2026-12-01T08:00:00Z", "request": "rq_withdrawn", "ref": "K-cust-3", "fields": [], "contact": {"m": [{"id": "m1", "t": "Work", "al": 1, "a": "beispiel-gmbh.p4x8c2rd@example.org"}, {"id": "m2", "t": "Other", "al": 1, "a": "beispiel-gmbh.zz11aa22@example.net"}, {"id": "m3", "t": "Home", "a": "clara@example.org"}]}}], "removed": []}, "expect": [{"userId": "cust-3", "kind": "m", "id": "m1", "reason": "replaced", "address": "beispiel-gmbh.k7q2m9ab@example.org", "at": "2026-12-13T12:00:00.000Z"}, {"userId": "cust-3", "kind": "m", "id": "m4", "reason": "removed", "at": "2026-12-13T12:00:00.000Z"}], "next": {"cust-3": {"m": ["m1", "m2", "m3"], "v": {"m": {"m1": "691ceefcc93c5c8b", "m2": "d89f89155f1a223e", "m3": "f6d3c2a7c6c2b9e6"}}, "al": {"m1": "beispiel-gmbh.p4x8c2rd@example.org", "m2": "beispiel-gmbh.zz11aa22@example.net"}}}},
  {"name": "contact unavailable", "why": "the card cannot be read now (contact null): unavailable is not withdrawn; the previous state is kept", "previous": {"cust-4": {"m": ["m1"], "n": ["g"]}}, "current": {"at": "2026-12-13T12:00:00.000Z", "customers": [{"userId": "cust-4", "since": "2026-12-01T08:00:00Z", "request": "rq_withdrawn", "ref": "K-cust-4", "fields": [], "contact": null}], "removed": []}, "expect": [], "next": {"cust-4": {"m": ["m1"], "n": ["g"]}}},
  {"name": "first pull", "why": "no state yet: nothing is reported, the state is stored", "previous": null, "current": {"at": "2026-12-13T12:00:00.000Z", "customers": [{"userId": "cust-5", "since": "2026-12-01T08:00:00Z", "request": "rq_withdrawn", "ref": "K-cust-5", "fields": [], "contact": {"n": {"g": "Dora", "f": "Beispiel"}, "m": [{"id": "m1", "t": "Work", "al": 1, "a": "beispiel-gmbh.abcd1234@example.org"}], "p": [{"id": "p1", "t": "Mobile", "n": "+49 151 00000000"}]}}], "removed": []}, "expect": [], "next": {"cust-5": {"m": ["m1"], "p": ["p1"], "n": ["g", "f"], "v": {"m": {"m1": "ebedd31888056fce"}, "p": {"p1": "ef6eb3b167f8d3eb"}, "n": {"g": "6241aeb71b72e81f", "f": "0a797d8f72a15453"}}, "al": {"m1": "beispiel-gmbh.abcd1234@example.org"}}}},
  {"name": "customer removed", "why": "cust-6 stopped sharing (a removal notice covers it) and cust-7 is no longer a customer: both states are dropped, nothing is withdrawn; cust-9 is new", "previous": {"cust-6": {"m": ["m1"], "n": ["g", "f"]}, "cust-7": {"p": ["p1"]}, "cust-8": {"m": ["m1"]}}, "current": {"at": "2026-12-13T12:00:00.000Z", "customers": [{"userId": "cust-8", "since": "2026-12-01T08:00:00Z", "request": "rq_withdrawn", "ref": "K-cust-8", "fields": [], "contact": {"m": [{"id": "m1", "t": "Home", "a": "emil@example.org"}]}}, {"userId": "cust-9", "since": "2026-12-01T08:00:00Z", "request": "rq_withdrawn", "ref": "K-cust-9", "fields": [], "contact": {"n": {"g": "Fritz"}}}], "removed": [{"userId": "cust-6", "ref": "K-cust-6", "at": "2026-12-13T11:00:00Z"}]}, "expect": [], "next": {"cust-8": {"m": ["m1"], "v": {"m": {"m1": "55b6925d3a59d02b"}}}, "cust-9": {"n": ["g"], "v": {"n": {"g": "05d515e40efa3c51"}}}}},
  {"name": "newer lists", "why": "a social media profile (s2) and a bank account (b1) were taken out of the company's view; the messenger and the payment handle stay", "previous": {"cust-10": {"sm": ["s1", "s2"], "im": ["i1"], "ba": ["b1"], "pa": ["p1"], "n": ["g"]}}, "current": {"at": "2026-12-13T12:00:00.000Z", "customers": [{"userId": "cust-10", "since": "2026-12-01T08:00:00Z", "request": "rq_withdrawn", "ref": "K-cust-10", "fields": [], "contact": {"n": {"g": "Kim"}, "sm": [{"id": "s1", "t": "Mastodon", "u": "@kim@social.example"}], "im": [{"id": "i1", "t": "Signal", "h": "+49 171 9999999"}], "pa": [{"id": "p1", "t": "PayPal", "v": "kim"}]}}], "removed": []}, "expect": [{"userId": "cust-10", "kind": "sm", "id": "s2", "reason": "removed", "at": "2026-12-13T12:00:00.000Z"}, {"userId": "cust-10", "kind": "ba", "id": "b1", "reason": "removed", "at": "2026-12-13T12:00:00.000Z"}], "next": {"cust-10": {"sm": ["s1"], "im": ["i1"], "pa": ["p1"], "n": ["g"], "v": {"sm": {"s1": "645c896d3d18869a"}, "im": {"i1": "ba30ae8583f4242e"}, "pa": {"p1": "4ee3da341cbb6475"}, "n": {"g": "03c42a01c33f4412"}}}}},
  {"name": "profile-more lists", "why": "a language (l2), a booking link (k1), a business identifier (t1), a relation (r1), a wishlist link (w1) and a size (z2) were taken out of the company's view; the rest stays (API docs/profile-more-draft.md)", "previous": {"cust-11": {"lg": ["l1", "l2"], "bk": ["k1"], "tx": ["t1", "t2"], "rl": ["r1"], "wl": ["w1"], "sz": ["z1", "z2"], "n": ["g"]}}, "current": {"at": "2026-12-14T12:00:00.000Z", "customers": [{"userId": "cust-11", "since": "2026-12-01T08:00:00Z", "request": "rq_withdrawn", "ref": "K-cust-11", "fields": [], "contact": {"n": {"g": "Ida"}, "lg": [{"id": "l1", "c": "de", "lv": "native"}], "tx": [{"id": "t2", "t": "TaxNumber", "v": "12/345/67890", "co": "DE"}], "sz": [{"id": "z1", "t": "Shoes", "v": "38", "sy": "EU"}], "rh": {"tz": "Europe/Berlin", "d": [[], [], [], [], [], [], []]}}}], "removed": []}, "expect": [{"userId": "cust-11", "kind": "lg", "id": "l2", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-11", "kind": "bk", "id": "k1", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-11", "kind": "tx", "id": "t1", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-11", "kind": "rl", "id": "r1", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-11", "kind": "wl", "id": "w1", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-11", "kind": "sz", "id": "z2", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}], "next": {"cust-11": {"lg": ["l1"], "tx": ["t2"], "sz": ["z1"], "rh": ["rh"], "n": ["g"], "v": {"lg": {"l1": "fcb8d62e60b3e03a"}, "tx": {"t2": "dee9e46aff3d84bf"}, "sz": {"z1": "774212806993d7b4"}, "rh": {"rh": "d518f45998ab17f3"}, "n": {"g": "ef621a970acdb125"}}}}},
  {"name": "public keys", "why": "an OpenPGP key (k2) was taken out of the company's view; the other key (k1) stays", "previous": {"cust-11": {"pk": ["k1", "k2"], "n": ["g"]}}, "current": {"at": "2026-12-13T12:00:00.000Z", "customers": [{"userId": "cust-11", "since": "2026-12-01T08:00:00Z", "request": "rq_withdrawn", "ref": "K-cust-11", "fields": [], "contact": {"n": {"g": "Lea"}, "pk": [{"id": "k1", "t": "OpenPGP", "fp": "87262F469A778BC679185F8C9653BB98C8005424"}]}}], "removed": []}, "expect": [{"userId": "cust-11", "kind": "pk", "id": "k2", "reason": "removed", "at": "2026-12-13T12:00:00.000Z"}], "next": {"cust-11": {"pk": ["k1"], "n": ["g"], "v": {"pk": {"k1": "54100f567afe3d70"}, "n": {"g": "f0865341ff0e36cf"}}}}},
  {"name": "more kinds", "why": "organisations, web sites and contact persons (w1, c2), the reachability (rh) and the away notice (aw, as one pseudo id), and the name parts lf, nn, ad, pg, pf, pr, ab were taken out of the company's view; o1, c1 and rh stay (security review 2026-12-14 A6)", "previous": {"cust-12": {"o": ["o1"], "w": ["w1"], "cp": ["c1", "c2"], "rh": ["rh"], "aw": ["aw"], "n": ["g", "f", "lf", "nn", "ad", "pg", "pf", "pr", "ab"], "v": {"o": {"o1": "bdc882c80e69401a"}, "w": {"w1": "2930db8574a8faf9"}, "cp": {"c1": "4f83efa7ec2ed7e1", "c2": "1780e0e4e73f568f"}, "rh": {"rh": "67bae8ca02f4af62"}, "aw": {"aw": "0c187d4bb81d5fb8"}, "n": {"g": "eee5ccdf4cce6954", "f": "8ee2083760e41be8", "lf": "cc3fcbd35b076c68", "nn": "e9578d34a2edad97", "ad": "b51039b0266cf2dc", "pg": "4948a5054e8532fd", "pf": "f2da44a6ba915dbe", "pr": "fcca6b746d0b43c7", "ab": "a62b0b3dea6c4dca"}}}}, "current": {"at": "2026-12-14T12:00:00.000Z", "customers": [{"userId": "cust-12", "since": "2026-12-01T08:00:00Z", "request": "rq_withdrawn", "ref": "K-cust-12", "fields": [], "contact": {"n": {"g": "Jan", "f": "Kowalski"}, "o": [{"id": "o1", "c": "Kowalski GmbH", "ti": "CEO"}], "cp": [{"id": "c1", "t": "Sales", "nm": "Ola", "p": "+48 22 0000000"}], "rh": {"tz": "Europe/Warsaw", "d": [["09:00-17:00"], [], [], [], [], [], []], "x": "mornings"}}}], "removed": []}, "expect": [{"userId": "cust-12", "kind": "w", "id": "w1", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-12", "kind": "cp", "id": "c2", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-12", "kind": "aw", "id": "aw", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-12", "kind": "n", "id": "lf", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-12", "kind": "n", "id": "nn", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-12", "kind": "n", "id": "ad", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-12", "kind": "n", "id": "pg", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-12", "kind": "n", "id": "pf", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-12", "kind": "n", "id": "pr", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-12", "kind": "n", "id": "ab", "reason": "removed", "at": "2026-12-14T12:00:00.000Z"}], "next": {"cust-12": {"o": ["o1"], "cp": ["c1"], "rh": ["rh"], "n": ["g", "f"], "v": {"o": {"o1": "bdc882c80e69401a"}, "cp": {"c1": "4f83efa7ec2ed7e1"}, "rh": {"rh": "67bae8ca02f4af62"}, "n": {"g": "eee5ccdf4cce6954", "f": "8ee2083760e41be8"}}}}},
  {"name": "values replaced", "why": "a value changed under the same id is withdrawn too (reason replaced, without the value): the IBAN of b1, the relation's name r1, the size z1, the family name, the reachability note; p1 only changed its type and lost pf, and the individual address of m1 is the same: nothing (security review 2026-12-14 A6)", "previous": {"cust-13": {"m": ["m1"], "p": ["p1"], "ba": ["b1"], "rl": ["r1"], "sz": ["z1"], "rh": ["rh"], "aw": ["aw"], "n": ["g", "f"], "v": {"m": {"m1": "217b562411f11d22"}, "p": {"p1": "bcf7e0193e807c9f"}, "ba": {"b1": "dbc032001faf11a3"}, "rl": {"r1": "cbe2a1a698753642"}, "sz": {"z1": "774212806993d7b4"}, "rh": {"rh": "c81118a3e67d1952"}, "aw": {"aw": "0c187d4bb81d5fb8"}, "n": {"g": "f19a9c16341ad9c5", "f": "ad280131c8263a8b"}}, "al": {"m1": "beispiel-gmbh.k7q2m9ab@example.org"}}}, "current": {"at": "2026-12-14T12:00:00.000Z", "customers": [{"userId": "cust-13", "since": "2026-12-01T08:00:00Z", "request": "rq_withdrawn", "ref": "K-cust-13", "fields": [], "contact": {"n": {"g": "Mia", "f": "Weber-Schmidt"}, "p": [{"id": "p1", "t": "Work", "n": "+49 151 11111111"}], "m": [{"id": "m1", "t": "Work", "al": 1, "a": "beispiel-gmbh.k7q2m9ab@example.org"}], "ba": [{"id": "b1", "t": "Home", "ib": "GB33BUKB20201555555555", "ho": "Mia Weber"}], "rl": [{"id": "r1", "t": "Child", "nm": "Lena Marie"}], "sz": [{"id": "z1", "t": "Shoes", "v": "39", "sy": "EU"}], "rh": {"tz": "Europe/Berlin", "x": "mornings"}, "aw": {"u": "2026-12-20", "t": "Away"}}}], "removed": []}, "expect": [{"userId": "cust-13", "kind": "ba", "id": "b1", "reason": "replaced", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-13", "kind": "rl", "id": "r1", "reason": "replaced", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-13", "kind": "sz", "id": "z1", "reason": "replaced", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-13", "kind": "rh", "id": "rh", "reason": "replaced", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-13", "kind": "n", "id": "f", "reason": "replaced", "at": "2026-12-14T12:00:00.000Z"}], "next": {"cust-13": {"m": ["m1"], "p": ["p1"], "ba": ["b1"], "rl": ["r1"], "sz": ["z1"], "rh": ["rh"], "aw": ["aw"], "n": ["g", "f"], "v": {"m": {"m1": "217b562411f11d22"}, "p": {"p1": "bcf7e0193e807c9f"}, "ba": {"b1": "c0c431f83bd74007"}, "rl": {"r1": "27622d4d45aa9a3e"}, "sz": {"z1": "9765ffe7b9170fe8"}, "rh": {"rh": "7c231829d7dcae69"}, "aw": {"aw": "0c187d4bb81d5fb8"}, "n": {"g": "f19a9c16341ad9c5", "f": "6ecf5396fe9cf4bd"}}, "al": {"m1": "beispiel-gmbh.k7q2m9ab@example.org"}}}},
  {"name": "year hidden", "why": "e1's year is now hidden from the company (reason reduced); e2's date changed (replaced); e3 only changed its label: nothing (security review 2026-12-14 A6)", "previous": {"cust-14": {"e": ["e1", "e2", "e3"], "n": ["g"], "v": {"e": {"e1": "c764b212d667fdb5", "e2": "7d91c981f226cc69", "e3": "10035d3be1b5734c"}, "n": {"g": "3c6bd19908aca9d2"}}, "y": ["e1", "e2"]}}, "current": {"at": "2026-12-14T12:00:00.000Z", "customers": [{"userId": "cust-14", "since": "2026-12-01T08:00:00Z", "request": "rq_withdrawn", "ref": "K-cust-14", "fields": [], "contact": {"n": {"g": "Noah"}, "e": [{"id": "e1", "t": "Birthday", "d": "--04-01"}, {"id": "e2", "t": "Anniversary", "d": "2015-06-02"}, {"id": "e3", "t": "Custom", "l": "Saint's day", "d": "--12-06"}]}}], "removed": []}, "expect": [{"userId": "cust-14", "kind": "e", "id": "e1", "reason": "reduced", "at": "2026-12-14T12:00:00.000Z"}, {"userId": "cust-14", "kind": "e", "id": "e2", "reason": "replaced", "at": "2026-12-14T12:00:00.000Z"}], "next": {"cust-14": {"e": ["e1", "e2", "e3"], "n": ["g"], "v": {"e": {"e1": "3e3b82890f6b2fa8", "e2": "74a143721ea536b9", "e3": "10035d3be1b5734c"}, "n": {"g": "3c6bd19908aca9d2"}}, "y": ["e2"]}}}
]}
"""
    }
}
