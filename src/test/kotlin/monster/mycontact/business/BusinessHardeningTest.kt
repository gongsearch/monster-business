package monster.mycontact.business

import monster.mycontact.android.api.ApiException
import monster.mycontact.android.e2e.B64
import monster.mycontact.android.e2e.Json
import monster.mycontact.android.e2e.ListMarks
import monster.mycontact.android.e2e.Transport
import monster.mycontact.crypto.AccountKeys
import monster.mycontact.crypto.Aead
import monster.mycontact.crypto.Box
import monster.mycontact.crypto.Identity
import monster.mycontact.crypto.Tokens
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.net.HttpURLConnection
import java.net.URI
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.security.SecureRandom
import java.util.UUID

/**
 * Hostile or broken input that must not stop a pull or lose a removal (security review 2026-12-13: B11, B12, B21,
 * B22, B23). Built on the scenario of the test vectors, with a second customer (Carl) whose data go wrong.
 */
class BusinessHardeningTest {
    private val v = JSONObject(File("vectors/business-v1.json").readText())
    private val ids = v.getJSONObject("ids")
    private val companyId = ids.getString("company")
    private val company = Identity.fromSeed(unhex(v.getJSONObject("login").getString("identitySeedHex")))
    private val ak = unhex(v.getJSONObject("login").getString("accountKeyHex"))
    private val random = SecureRandom()
    private var marks: ListMarks.Store? = null

    // the rollback marks are global: each test starts with its own, and the vectors' test gets its own back
    @Before
    fun saveMarks() {
        marks = ListMarks.store
        freshMarks()
    }

    private fun freshMarks() {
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
    }

    @After
    fun restoreMarks() {
        marks?.let { ListMarks.store = it }
    }

    private fun bytes(n: Int) = ByteArray(n).also { random.nextBytes(it) }
    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    // ------------------------------------------------------------------ B12: one customer cannot stop a pull

    @Test
    fun mailboxKeyWithoutViewId() {
        val s = stand()
        val (k, _) = carlView(s)
        val carl = withCarl(s, """{"k":"${B64.enc(k)}","kv":1}""".toByteArray())
        expectCarlUnavailable(pull(s), carl)
    }

    @Test
    fun mailboxKeyWithWrongTypes() {
        for (raw in listOf("""{"k":"%k","kv":1,"p":5}""", """{"k":"%k","kv":"1","p":"%p"}""", """{"k":"%k","kv":1e400,"p":"%p"}""",
            """{"k":5,"kv":1,"p":"%p"}""", """{"k":"%k","kv":1,"p":"not-a-uuid"}""", """["k"]""", """{"k":"%k","kv":1,"p":"%p","pa":[1]}""")) {
            freshMarks()
            val s = stand()
            val (k, view) = carlView(s)
            val carl = withCarl(s, raw.replace("%k", B64.enc(k)).replace("%p", view).toByteArray())
            expectCarlUnavailable(pull(s), carl)
        }
    }

    @Test
    fun viewThatDoesNotOpen() {
        val s = stand()
        val k = bytes(32)
        val view = UUID.randomUUID().toString()
        s.views.put(view, JSONObject().put("data", B64.enc(Aead.seal(bytes(32), "{}".toByteArray(), Tokens.viewAad(UUID.fromString(view), 1))))
            .put("keyVersion", 1).put("version", 1))
        val carl = withCarl(s, key(k, view))
        expectCarlUnavailable(pull(s), carl)
    }

    @Test
    fun goodKeyOpens() {
        val s = stand()
        val (k, view) = carlView(s)
        val carl = withCarl(s, key(k, view))
        val got = pull(s)
        assertEquals("Carl", customer(got, carl).getJSONObject("contact").getJSONObject("n").getString("g"))
    }

    @Test
    fun eventWithInfiniteTime() {
        val s = stand()
        val carl = Identity.fromSeed(bytes(32))
        val carlId = UUID.randomUUID().toString()
        s.keys.put(carlId, B64.enc(carl.bundle().encoded()))
        val event = """{"c":"2026-12-13T11:00:00Z","f":"$carlId","i":"inf-event-1","m":"${UUID.randomUUID()}","o":"$carlId","t":1e400,"type":"shared"}"""
        s.inbox.add(JSONObject().put("id", "inf").put("data", B64.enc(Box.sealSigned(carl, company.bundle(), "inbox:$companyId", event.toByteArray()))))
        val got = pull(s)
        assertEquals(listOf("K-1002"), refs(got))
        assertTrue(Json.objects(got.getJSONArray("customers")).none { it.getString("userId") == carlId })
        assertTrue("inf" in s.applied)
    }

    // ------------------------------------------------------------------ B21: only the customer signs a mailbox key

    @Test
    fun mailboxKeySignedByTheCompanyItself() {
        val s = stand()
        val (k, view) = carlView(s)
        val carl = withCarl(s, key(k, view), signer = company)
        expectCarlUnavailable(pull(s), carl)
    }

    @Test
    fun unsignedMailboxKeyEvenWhenConverted() {
        val s = stand()
        val (k, view) = carlView(s)
        val carl = withCarl(s, key(k, view), unsigned = true, mig = true)
        expectCarlUnavailable(pull(s), carl)
    }

    // ------------------------------------------------------------------ B1, B19: attestations

    @Test
    fun attestationKeyNotPinned() {
        // the stand-in server's key is the vectors' own: with the built-in pins nothing counts as verified
        val s = stand()
        val got = pull(s)
        val anna = customer(got, ids.getString("anna"))
        assertTrue(Json.objects(anna.getJSONArray("fields")).all { it.getInt("verified") == 0 })
        assertNotNull(anna.optJSONObject("contact"))
        val pinned = MonsterBusiness.login(v.getJSONObject("scenario").getString("apiKey"), s, listOf(v.getJSONObject("attestation").getJSONObject("key").getString("fp"))) { s.get(it) }
            .use { it.pull() }.toJson()
        assertEquals(1, Json.objects(customer(pinned, ids.getString("anna")).getJSONArray("fields")).first { it.getString("t") == "mail" }.getInt("verified"))
    }

    @Test
    fun attestationPins() {
        assumeTrue(System.getenv("MONSTER_ATTESTATION_FP") == null)
        assertEquals(listOf(Attestations.PRODUCTION_FP), Attestations.defaults("https://mycontact.monster"))
        assertEquals(listOf(Attestations.PRODUCTION_FP), Attestations.defaults("https://localhost.example.org"))
        assertEquals(listOf(Attestations.PRODUCTION_FP, Attestations.DEVELOPMENT_FP), Attestations.defaults("http://127.0.0.1:8090"))
        assertEquals(listOf(Attestations.PRODUCTION_FP, Attestations.DEVELOPMENT_FP), Attestations.defaults("http://localhost:8090/"))
    }

    // ------------------------------------------------------------------ B11: removals are not lost

    @Test
    fun errorAfterTheNotices() {
        val s = stand()
        s.fail["/api/v2/views/read"] = ApiException(402, "credit_low")
        try {
            pull(s)
            fail("the pull must fail")
        } catch (e: ApiException) {
            assertEquals(402, e.status)
        }
        assertTrue(s.consents.isEmpty())
        assertEquals(1, list(s).getJSONArray("nts").length())
        s.fail.clear()
        assertEquals(listOf("K-1002"), refs(pull(s)))
        assertEquals(1, s.consents.size)
        assertEquals(0, list(s).getJSONArray("nts").length())
    }

    @Test
    fun confirmationFails() {
        val s = stand()
        s.fail["/api/v2/consent/add"] = ApiException(500, "internal")
        assertEquals(listOf("K-1002"), refs(pull(s)))
        assertEquals(1, list(s).getJSONArray("nts").length())
        s.fail.clear()
        assertEquals(listOf("K-1002"), refs(pull(s)))
        assertEquals(emptyList<String>(), refs(pull(s)))
    }

    @Test
    fun confirmLater() {
        val s = stand()
        login(s).use { monster ->
            val first = monster.pull(false)
            assertEquals(listOf("K-1002"), first.removed.map { it.ref })
            assertTrue(s.consents.isEmpty())
            assertEquals(listOf("K-1002"), monster.pull(false).removed.map { it.ref })
            assertEquals(listOf("K-1002"), monster.confirmRemovals(first.removed).map { it.ref })
            assertEquals(1, s.consents.size)
            assertTrue(monster.pull(false).removed.isEmpty())
            assertTrue(monster.confirmRemovals(first.removed).isEmpty())
            assertTrue(!first.toJson().getJSONArray("removed").getJSONObject(0).has("mailbox"))
        }
        assertTrue("/api/account/logout" in s.calls)
    }

    // ------------------------------------------------------------------ B22: FileMarks fail closed

    @Test
    fun fileMarks() {
        val dir = Files.createTempDirectory("marks").toFile()
        try {
            val state = File(dir, "state")
            val marks = FileMarks(state)
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(state.toPath())))
            assertNull(marks.get("a"))
            marks.put("a", 7)
            assertEquals(7L, FileMarks(state).get("a"))
            val file = File(state, "list-marks.json")
            for (damaged in listOf("{", "[]", "", "\u0000")) {
                file.writeText(damaged)
                expectFailure { marks.get("a") }
                expectFailure { marks.put("b", 1) }
            }
            file.writeText("""{"a":7}""")
            if (System.getProperty("user.name") != "root") {
                Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("---------"))
                expectFailure { marks.get("a") }
                expectFailure { marks.put("b", 1) }
                Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------"))
            }
            assertEquals(7L, marks.get("a"))
        } finally {
            dir.deleteRecursively()
        }
    }

    /** The state for withdrawn values (PROTOCOL.md §8.1): mode 600, per account, a damaged file fails closed. */
    @Test
    fun withdrawnState() {
        val dir = Files.createTempDirectory("marks").toFile()
        try {
            val state = File(dir, "state")
            val store = FileMarks(state)
            assertNull(store.loadWithdrawals("company"))
            store.saveWithdrawals("company", JSONObject().put("cust", JSONObject().put("m", JSONArray().put("m1"))))
            store.saveWithdrawals("other", JSONObject())
            store.put("a", 7) // the rollback marks are a file of their own
            val file = File(state, "withdrawn-state.json")
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file.toPath())))
            assertEquals("""{"cust":{"m":["m1"]}}""", Json.canonical(FileMarks(state).loadWithdrawals("company")))
            assertEquals(listOf("list-marks.json", "withdrawn-state.json"), state.list()!!.sorted())
            for (damaged in listOf("{", "[]", "", "\u0000")) {
                file.writeText(damaged)
                expectFailure { store.loadWithdrawals("company") }
                expectFailure { store.saveWithdrawals("company", JSONObject()) }
            }
            assertEquals(7L, store.get("a"))
        } finally {
            dir.deleteRecursively()
        }
    }

    /** The bridge's log of withdrawn values: like the removal log, a damaged line is skipped. */
    @Test
    fun bridgeWithdrawnLog() {
        val dir = Files.createTempDirectory("bridge").toFile()
        val token = B64.url(bytes(32))
        val state = File(dir, "state")
        val http = Bridge("mcm_xxxxxxxxxxxx." + B64.url(bytes(32)), "http://127.0.0.1:9", token, state).start("127.0.0.1", 0)
        try {
            File(state, "withdrawn.jsonl").writeText(
                """{"userId":"a","kind":"m","id":"m2","reason":"removed","at":"2026-12-13T10:00:00Z","n":1}""" + "\n{broken\n[1]\n" +
                    """{"userId":"a","kind":"m","id":"m1","reason":"replaced","address":"old@example.org","at":"2026-12-13T10:01:00Z","n":2}""" + "\n")
            val (status, body) = get(http.address.port, "/withdrawn?after=0", token)
            assertEquals(200, status)
            assertEquals(listOf("m2", "m1"), Json.objects(body!!.getJSONArray("entries")).map { it.getString("id") })
            assertEquals(2, body.getInt("last"))
            val after = get(http.address.port, "/withdrawn?after=1", token).second!!.getJSONArray("entries")
            assertEquals("old@example.org", after.getJSONObject(0).getString("address"))
            assertEquals(401, get(http.address.port, "/withdrawn", "wrong").first)
            assertEquals(0, get(http.address.port, "/removed?after=0", token).second!!.getInt("last"))
        } finally {
            http.stop(0)
            dir.deleteRecursively()
        }
    }

    // ------------------------------------------------------------------ B23: the bridge's removal log

    @Test
    fun bridgeRemovalLog() {
        val dir = Files.createTempDirectory("bridge").toFile()
        val token = B64.url(bytes(32))
        val state = File(dir, "state")
        val http = Bridge("mcm_xxxxxxxxxxxx." + B64.url(bytes(32)), "http://127.0.0.1:9", token, state).start("127.0.0.1", 0)
        try {
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(state.toPath())))
            val log = File(state, "removed.jsonl")
            log.writeText("""{"userId":"a","ref":null,"at":"2026-12-13T10:00:00Z","n":1}""" + "\nnot json\n{\"no\":\"number\"}\n" +
                """{"userId":"b","ref":"K-2","at":"2026-12-13T10:01:00Z","n":2}""" + "\n")
            val (status, body) = get(http.address.port, "/removed?after=0", token)
            assertEquals(200, status)
            assertEquals(listOf("a", "b"), Json.objects(body!!.getJSONArray("entries")).map { it.getString("userId") })
            assertEquals(2, body.getInt("last"))
            assertEquals(1, get(http.address.port, "/removed?after=1", token).second!!.getJSONArray("entries").length())
            assertEquals(401, get(http.address.port, "/removed", "wrong").first)

            // a symbolic link in place of the log is not followed
            val elsewhere = File(dir, "elsewhere.jsonl").also { it.writeText(log.readText()) }
            log.delete()
            Files.createSymbolicLink(log.toPath(), elsewhere.toPath())
            assertEquals(500, get(http.address.port, "/removed?after=0", token).first)
        } finally {
            http.stop(0)
            dir.deleteRecursively()
        }
    }

    /** A program that runs the bridge inside itself pulls through it (logs first) and hears of every pull (onPull). */
    @Test
    fun bridgePullForEmbedding() {
        val dir = Files.createTempDirectory("bridge").toFile()
        val token = B64.url(bytes(32))
        val state = File(dir, "state")
        val s = stand()
        val server = serve(s)
        try {
            val bridge = Bridge(v.getJSONObject("scenario").getString("apiKey"), "http://127.0.0.1:${server.address.port}", token, state)
            val heard = ArrayList<Pull>()
            bridge.onPull = { heard.add(it) }
            val result = bridge.pull() // without start(): no HTTP of its own
            assertEquals(1, heard.size)
            assertEquals(result.toString(), heard[0].toJson().toString())
            assertEquals(listOf("K-1002"), refs(result))
            // the removal went into the log before it was confirmed, as with POST /pull
            assertTrue(File(state, "removed.jsonl").readText().contains("K-1002"))

            // through HTTP too; a listener that fails does not change the answer
            bridge.onPull = { throw IllegalStateException("broken listener") }
            val http = bridge.start("127.0.0.1", 0)
            try {
                val c = URI.create("http://127.0.0.1:${http.address.port}/pull").toURL().openConnection() as HttpURLConnection
                c.requestMethod = "POST"
                c.setRequestProperty("Authorization", "Bearer $token")
                assertEquals(200, c.responseCode)
                assertEquals(result.getJSONArray("customers").length(), JSONObject(c.inputStream.use { String(it.readAllBytes()) }).getJSONArray("customers").length())
            } finally {
                http.stop(0)
            }
        } finally {
            server.stop(0)
            dir.deleteRecursively()
        }
    }

    /**
     * The logs keep an entry 30 days after it was logged (business terms, clause 3.3): older ones are deleted on start,
     * when read and after each pull; the numbers n keep growing.
     */
    @Test
    fun bridgeLogsPruned() {
        val dir = Files.createTempDirectory("bridge").toFile()
        val token = B64.url(bytes(32))
        val state = File(dir, "state").also { FileMarks.privateDirectory(it) }
        var now = java.time.Instant.parse("2027-02-01T12:00:00Z")
        val log = File(state, "withdrawn.jsonl")
        log.writeText(
            """{"userId":"a","kind":"m","id":"m1","reason":"replaced","address":"old@example.org","at":"2026-12-31T11:00:00Z","n":1,"logged":"2026-12-31T11:00:00Z"}""" + "\n" +
                """{"userId":"a","kind":"m","id":"m2","reason":"removed","at":"2027-01-31T12:00:00Z","n":2,"logged":"2027-01-31T12:00:00Z"}""" + "\n" +
                // written by version 1.3, without "logged": kept 30 days from now
                """{"userId":"b","kind":"n","id":"g","reason":"removed","at":"2026-12-13T10:00:00Z","n":3}""" + "\n{broken\n")
        val bridge = Bridge("mcm_xxxxxxxxxxxx." + B64.url(bytes(32)), "http://127.0.0.1:9", token, state).also { it.now = { now } }
        val http = bridge.start("127.0.0.1", 0)
        try {
            // pruned on start: the old address is gone from the file, the damaged line too
            assertTrue(!log.readText().contains("old@example.org"))
            assertTrue(!log.readText().contains("broken"))
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(log.toPath())))
            val body = get(http.address.port, "/withdrawn?after=0", token).second!!
            assertEquals(listOf(2L, 3L), Json.objects(body.getJSONArray("entries")).map { it.getLong("n") })
            assertEquals("2027-02-01T12:00:00Z", Json.objects(body.getJSONArray("entries"))[1].getString("logged"))
            assertEquals(3, body.getInt("last"))

            // 31 days later, when read: all gone, but last stays 3
            now = now.plus(java.time.Duration.ofDays(31))
            val later = get(http.address.port, "/withdrawn?after=0", token).second!!
            assertEquals(0, later.getJSONArray("entries").length())
            assertEquals(3, later.getInt("last"))
            assertEquals("", log.readText())
            assertEquals("3", File(state, "withdrawn.last").readText().trim())
            assertEquals(0, get(http.address.port, "/removed?after=0", token).second!!.getInt("last"))
        } finally {
            bridge.stop()
            dir.deleteRecursively()
        }
    }

    /** After a pull, new entries go on from the highest n given before, and old ones are deleted. */
    @Test
    fun bridgePullAfterPrune() {
        val dir = Files.createTempDirectory("bridge").toFile()
        val state = File(dir, "state").also { FileMarks.privateDirectory(it) }
        val log = File(state, "removed.jsonl")
        log.writeText("""{"userId":"x","ref":"OLD-1","at":"2026-10-01T10:00:00Z","n":7,"logged":"2026-10-01T10:00:00Z"}""" + "\n")
        File(state, "removed.last").writeText("9\n")
        val s = stand()
        val server = serve(s)
        try {
            val bridge = Bridge(v.getJSONObject("scenario").getString("apiKey"), "http://127.0.0.1:${server.address.port}", B64.url(bytes(32)), state)
            bridge.pull()
            val lines = log.readLines().filter { it.isNotBlank() }.map { JSONObject(it) }
            assertEquals(listOf("K-1002"), lines.map { it.getString("ref") })
            assertEquals(10L, lines[0].getLong("n"))
            assertTrue(lines[0].has("logged"))
            assertEquals("10", File(state, "removed.last").readText().trim())
        } finally {
            server.stop(0)
            dir.deleteRecursively()
        }
    }

    /** stop() ends the bridge's threads; they are daemon threads, so a bridge never keeps the program running. */
    @Test
    fun bridgeStopEndsThreads() {
        fun bridgeThreads() = Thread.getAllStackTraces().keys.filter { it.name.startsWith("monster-business-bridge-") && it.isAlive }.toSet()
        val dir = Files.createTempDirectory("bridge").toFile()
        val token = B64.url(bytes(32))
        val before = bridgeThreads()
        val bridge = Bridge("mcm_xxxxxxxxxxxx." + B64.url(bytes(32)), "http://127.0.0.1:9", token, File(dir, "state"))
        try {
            repeat(3) {
                val http = bridge.start("127.0.0.1", 0)
                assertEquals(200, get(http.address.port, "/removed?after=0", token).first)
                bridge.stop()
            }
            val http = bridge.start("127.0.0.1", 0)
            assertEquals(200, get(http.address.port, "/health", token).first)
            val mine = bridgeThreads() - before
            assertTrue(mine.isNotEmpty())
            assertTrue(mine.all { it.isDaemon })
            bridge.stop()
            for (t in bridgeThreads() - before) t.join(5000)
            assertEquals(emptySet<Thread>(), bridgeThreads() - before)
        } finally {
            bridge.stop()
            dir.deleteRecursively()
        }
    }

    /** The stand-in over HTTP on 127.0.0.1 (the bridge takes a server address). */
    private fun serve(s: Stand): com.sun.net.httpserver.HttpServer {
        val http = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
        http.createContext("/") { ex ->
            try {
                val (status, bytes) = try {
                    if (ex.requestMethod == "GET") 200 to s.get(ex.requestURI.path)
                    else {
                        val body = ex.requestBody.use { String(it.readAllBytes()) }
                        200 to s.post(ex.requestURI.path, if (body.isBlank()) JSONObject() else JSONObject(body)).toString().toByteArray()
                    }
                } catch (e: ApiException) {
                    e.status to JSONObject().put("error", e.code ?: "x").toString().toByteArray()
                }
                ex.sendResponseHeaders(status, bytes.size.toLong())
                ex.responseBody.use { it.write(bytes) }
            } finally {
                ex.close()
            }
        }
        http.start()
        return http
    }

    private fun get(port: Int, path: String, token: String): Pair<Int, JSONObject?> {
        val c = URI.create("http://127.0.0.1:$port$path").toURL().openConnection() as HttpURLConnection
        c.setRequestProperty("Authorization", "Bearer $token")
        val status = c.responseCode
        val text = (if (status < 400) c.inputStream else c.errorStream)?.use { String(it.readAllBytes()) }
        return status to text?.let { JSONObject(it) }
    }

    // ------------------------------------------------------------------ helpers

    private fun expectFailure(action: () -> Unit) {
        try {
            action()
        } catch (_: Exception) {
            return
        }
        fail("must fail")
    }

    private fun key(k: ByteArray, view: String) = Json.canonical(JSONObject().put("k", B64.enc(k)).put("kv", 1).put("p", view)).toByteArray()

    private fun refs(pull: JSONObject) = Json.objects(pull.getJSONArray("removed")).map { it.optString("ref") }

    private fun customer(pull: JSONObject, id: String) = Json.objects(pull.getJSONArray("customers")).first { it.getString("userId") == id }

    private fun expectCarlUnavailable(pull: JSONObject, carl: String) {
        assertEquals(listOf("K-1002"), refs(pull))
        assertNotNull(customer(pull, ids.getString("anna")).optJSONObject("contact"))
        val c = customer(pull, carl)
        assertTrue(c.isNull("contact"))
        assertEquals("K-1003", c.getString("ref"))
    }

    private fun login(s: Stand) = MonsterBusiness.login(v.getJSONObject("scenario").getString("apiKey"), s) { s.get(it) }

    private fun pull(s: Stand): JSONObject = login(s).use { it.pull() }.toJson()

    private fun stand() = Stand(JSONObject(v.getJSONObject("scenario").getJSONObject("server").toString()))

    private fun list(s: Stand) = JSONObject(String(Aead.open(AccountKeys.derive(ak, "connections"), B64.dec(s.listData), Tokens.listAad(companyId))))

    private fun putList(s: Stand, list: JSONObject) {
        s.listData = B64.enc(Aead.seal(AccountKeys.derive(ak, "connections"), list.toString().toByteArray(), Tokens.listAad(companyId)))
    }

    /** A view for Carl that opens, so only his mailbox key decides. */
    private fun carlView(s: Stand): Pair<ByteArray, String> {
        val k = bytes(32)
        val view = UUID.randomUUID().toString()
        val data = Aead.seal(k, """{"c":{"n":{"g":"Carl"}},"v":1}""".toByteArray(), Tokens.viewAad(UUID.fromString(view), 1))
        s.views.put(view, JSONObject().put("data", B64.enc(data)).put("keyVersion", 1).put("version", 1))
        return k to view
    }

    /** Carl, a second customer whose mailbox key is [plaintext] (signed by Carl unless told otherwise). */
    private fun withCarl(s: Stand, plaintext: ByteArray, signer: Identity? = null, unsigned: Boolean = false, mig: Boolean = false): String {
        val carl = Identity.fromSeed(bytes(32))
        val carlId = UUID.randomUUID().toString()
        val m = UUID.randomUUID().toString()
        s.keys.put(carlId, B64.enc(carl.bundle().encoded()))
        val l = list(s)
        val book = l.getJSONArray("ab").getJSONObject(0).getString("id")
        l.getJSONArray("in").put(JSONObject().put("m", m).put("o", carlId).put("c", "2026-12-13T11:00:00Z").put("b", JSONArray().put(book))
            .put("dr", JSONObject().put("id", "rq_carlcarlcarl1").put("ref", "K-1003")
                .put("f", JSONArray().put(JSONObject().put("t", "name").put("e", "n").put("l", 0).put("s", "ok")))))
        if (mig) l.put("mig", JSONObject().put(m, 1))
        putList(s, l)
        val context = "mailbox:$m"
        val wrapped = if (unsigned) Box.seal(company.bundle(), context, plaintext) else Box.sealSigned(signer ?: carl, company.bundle(), context, plaintext)
        s.mailboxes.put(m, JSONObject().put("mailbox", m).put("wrappedKey", B64.enc(wrapped)).put("keyVersion", 1).put("viewVersion", 1)
            .put("updated", "2026-12-13T11:00:01Z"))
        return carlId
    }

    /** The stand-in server of PROTOCOL.md §10, with routes that fail on demand. */
    private class Stand(state: JSONObject) : Transport {
        private val login = state.getJSONObject("login")
        private val accountData = state.getJSONObject("accountData")
        var listData: String = state.getJSONObject("list").getString("data")
        private var listVersion = state.getJSONObject("list").getLong("version")
        val inbox = Json.objects(state.getJSONArray("inbox")).toMutableList()
        val keys: JSONObject = state.getJSONObject("keys")
        val mailboxes: JSONObject = state.getJSONObject("mailboxes")
        val views: JSONObject = state.getJSONObject("views")
        private val verifyKey = state.getJSONObject("verifyKey")
        val consents = mutableListOf<JSONObject>()
        val applied = mutableListOf<String>()
        val calls = mutableListOf<String>()
        val fail = HashMap<String, Exception>()

        fun get(path: String): ByteArray {
            assertEquals("/api/verify/key", path)
            return verifyKey.toString().toByteArray()
        }

        override fun post(path: String, body: JSONObject): JSONObject {
            calls.add(path)
            fail[path]?.let { throw it }
            return when (path) {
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
    }
}
