package monster.mycontact.business

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import monster.mycontact.android.api.ApiException
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.concurrent.Executors

/**
 * The bridge (`java -jar monster-business.jar serve`, the Docker image): runs at the company, holds the API key, and
 * serves the decrypted data as plain JSON to the company's own systems on its own network. The data never reach
 * mycontact.monster in the clear. Every call except /health needs `Authorization: Bearer <MONSTER_BRIDGE_TOKEN>`.
 *
 * - `POST /pull`: pulls now and answers the result ({at, customers, removed}); removals also go into the removal log.
 * - `GET /customers`: the result of the last pull (pulls first if there was none).
 * - `GET /removed?after=<n>`: the removal log from entry n on ({entries: [{n, userId, ref, at}], last}); kept in the
 *   state directory, so no removal is lost if a caller misses a pull's answer.
 * - `GET /usage`: the metering counters. `GET /health`: {ok, version}, without the token.
 *
 * No TLS of its own: put it on a private network or behind your reverse proxy, never on the internet.
 */
class Bridge(
    private val apiKey: String,
    private val server: String,
    private val token: String,
    private val state: File,
) {
    private val removedLog = File(state, "removed.jsonl")
    private var client: MonsterBusiness? = null
    private var last: JSONObject? = null
    private val lock = Any()

    fun start(host: String, port: Int): HttpServer {
        require(token.length >= 32) { "MONSTER_BRIDGE_TOKEN must have at least 32 characters" }
        state.mkdirs()
        val http = HttpServer.create(InetSocketAddress(host, port), 0)
        http.createContext("/") { ex -> handle(ex) }
        http.executor = Executors.newFixedThreadPool(4)
        http.start()
        return http
    }

    private fun handle(ex: HttpExchange) {
        try {
            val path = ex.requestURI.path
            val method = ex.requestMethod
            if (path == "/health" && method == "GET") return send(ex, 200, JSONObject().put("ok", true).put("version", MonsterBusiness.VERSION))
            if (!authorized(ex)) return send(ex, 401, JSONObject().put("error", "token"))
            when {
                path == "/pull" && method == "POST" -> send(ex, 200, pull())
                path == "/customers" && method == "GET" -> send(ex, 200, synchronized(lock) { last } ?: pull())
                path == "/removed" && method == "GET" -> send(ex, 200, removed(query(ex)["after"]?.toLongOrNull() ?: 0))
                path == "/usage" && method == "GET" -> send(ex, 200, withClient { it.usage() })
                else -> send(ex, 404, JSONObject().put("error", "not_found"))
            }
        } catch (e: ApiException) {
            // the server's answer, e.g. 402 credit_low while the company's credit is overdrawn
            send(ex, if (e.status in 400..599) e.status else 502, JSONObject().put("error", e.code ?: "server"))
        } catch (e: Exception) {
            System.err.println("monster-business bridge: " + (e.message ?: e.toString()))
            send(ex, 500, JSONObject().put("error", "internal"))
        } finally {
            ex.close()
        }
    }

    private fun authorized(ex: HttpExchange): Boolean {
        val header = ex.requestHeaders.getFirst("Authorization") ?: return false
        if (!header.startsWith("Bearer ")) return false
        return MessageDigest.isEqual(header.removePrefix("Bearer ").trim().toByteArray(), token.toByteArray())
    }

    /** Runs with a logged-in client; logs in again once if the session ended (401). */
    private fun <T> withClient(action: (MonsterBusiness) -> T): T = synchronized(lock) {
        val c = client ?: MonsterBusiness.login(apiKey, server).also { client = it }
        try {
            action(c)
        } catch (e: ApiException) {
            if (e.status != 401) throw e
            client = null
            action(MonsterBusiness.login(apiKey, server).also { client = it })
        }
    }

    private fun pull(): JSONObject = withClient { c ->
        val result = c.pull().toJson()
        append(result.getJSONArray("removed"))
        last = result
        result
    }

    // ------------------------------------------------------------------ the removal log

    private fun append(removed: JSONArray) {
        if (removed.length() == 0) return
        var n = lastNumber()
        val lines = StringBuilder()
        for (i in 0 until removed.length()) lines.append(JSONObject(removed.getJSONObject(i).toString()).put("n", ++n).toString()).append('\n')
        if (!removedLog.exists()) {
            try {
                Files.createFile(removedLog.toPath(), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
            } catch (_: UnsupportedOperationException) {
                removedLog.createNewFile()
            }
        }
        Files.writeString(removedLog.toPath(), lines, StandardOpenOption.APPEND, StandardOpenOption.SYNC)
    }

    private fun entries(): List<JSONObject> =
        if (!removedLog.exists()) emptyList() else removedLog.readLines().filter { it.isNotBlank() }.map { JSONObject(it) }

    private fun lastNumber(): Long = entries().lastOrNull()?.optLong("n") ?: 0

    private fun removed(after: Long): JSONObject = synchronized(lock) {
        val all = entries()
        JSONObject().put("entries", JSONArray(all.filter { it.optLong("n") > after })).put("last", all.lastOrNull()?.optLong("n") ?: 0)
    }

    // ------------------------------------------------------------------ HTTP

    private fun query(ex: HttpExchange): Map<String, String> =
        (ex.requestURI.rawQuery ?: "").split('&').filter { '=' in it }.associate { it.substringBefore('=') to it.substringAfter('=') }

    private fun send(ex: HttpExchange, status: Int, body: JSONObject) {
        val bytes = (body.toString() + "\n").toByteArray()
        ex.responseHeaders.set("Content-Type", "application/json; charset=utf-8")
        ex.responseHeaders.set("Cache-Control", "no-store")
        ex.sendResponseHeaders(status, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }
}
