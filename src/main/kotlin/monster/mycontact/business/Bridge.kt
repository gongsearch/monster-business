package monster.mycontact.business

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import monster.mycontact.android.api.ApiException
import monster.mycontact.android.e2e.Json
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.Channels
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ExecutorService
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * The bridge (`java -jar monster-business.jar serve`, the Docker image): runs at the company, holds the API key, and
 * serves the decrypted data as plain JSON to the company's own systems on its own network. The data never reach
 * mycontact.monster in the clear. Every call except /health needs `Authorization: Bearer <MONSTER_BRIDGE_TOKEN>`.
 *
 * - `POST /pull`: pulls now and answers the result ({at, customers, removed, withdrawn}); removals and withdrawn values
 *   go into their logs first; only after that are the removals confirmed to the customers and the state for withdrawn
 *   values saved.
 * - `GET /customers`: the result of the last pull (pulls first if there was none).
 * - `GET /removed?after=<n>`: the removal log from entry n on ({entries: [{n, userId, ref, at, logged}], last}); kept in
 *   the state directory, so no removal is lost if a caller misses a pull's answer.
 * - `GET /withdrawn?after=<n>`: the log of withdrawn values (PROTOCOL.md §8.1) from entry n on ({entries: [{n, userId,
 *   kind, id, reason, address?, at, logged}], last}), kept the same way.
 *
 * Both logs keep an entry for [RETENTION] (30 days, the deletion period of the business terms, clause 3.3) after it was
 * logged (`logged`); older entries are deleted on start, after each pull and when a log is read. The numbers n keep
 * growing (the highest one given is kept in `<log>.last`), so `after=<n>` keeps working; a caller must take what it
 * needs within the 30 days.
 * - `GET /usage`: the metering counters. `GET /health`: {ok} without the token, {ok, version} with it.
 *
 * No TLS of its own: put it on a private network or behind your reverse proxy, never on the internet. Without Docker it
 * listens on 127.0.0.1 unless told otherwise (the image sets MONSTER_BRIDGE_HOST=0.0.0.0 inside its own network).
 */
class Bridge(
    private val apiKey: String,
    private val server: String,
    private val token: String,
    private val state: File,
) {
    private val removedLog = File(state, "removed.jsonl")
    private val withdrawnLog = File(state, "withdrawn.jsonl")
    private var client: MonsterBusiness? = null
    private var last: JSONObject? = null
    private val lock = Any()
    private val servers = ArrayList<Pair<HttpServer, ExecutorService>>()

    /** The time; for tests. */
    internal var now: () -> Instant = { Instant.now() }

    /**
     * Called after each pull (POST /pull, the first GET /customers, or [pull]) with its result, once the removals and
     * withdrawn values are in their logs; for a program that runs the bridge inside itself (monster-proxy's company
     * mode). An exception it throws is reported and does not change the pull's answer.
     */
    @Volatile
    var onPull: ((Pull) -> Unit)? = null

    fun start(host: String, port: Int): HttpServer {
        require(token.length >= 32) { "MONSTER_BRIDGE_TOKEN must have at least 32 characters" }
        FileMarks.privateDirectory(state)
        // a client that sends its request slowly (or not at all) gives up its thread after a few seconds; read by the
        // JDK's server once, when it is first used
        if (System.getProperty("sun.net.httpserver.maxReqTime") == null) System.setProperty("sun.net.httpserver.maxReqTime", REQUEST_SECONDS.toString())
        if (System.getProperty("sun.net.httpserver.maxRspTime") == null) System.setProperty("sun.net.httpserver.maxRspTime", RESPONSE_SECONDS.toString())
        try {
            synchronized(lock) { prune() }
        } catch (e: Exception) {
            System.err.println("monster-business bridge: the logs could not be pruned: " + (e.message ?: e.toString()))
        }
        // at most CONNECTIONS open connections (the JDK's server reads this once, when it is first used; M22)
        if (System.getProperty("jdk.httpserver.maxConnections") == null) System.setProperty("jdk.httpserver.maxConnections", CONNECTIONS.toString())
        val http = HttpServer.create(InetSocketAddress(host, port), BACKLOG)
        http.createContext("/") { ex -> handle(ex) }
        // daemon threads that end when idle: a server stopped without [stop] (only HttpServer.stop) leaves no threads.
        // The queue is bounded: with all workers busy and QUEUE requests waiting, a further one is closed unanswered
        // instead of piling up (M22).
        val pool = ThreadPoolExecutor(THREADS, THREADS, IDLE_SECONDS, TimeUnit.SECONDS, LinkedBlockingQueue(QUEUE), { r ->
            Thread(r, "monster-business-bridge-" + THREAD_NUMBER.incrementAndGet()).apply { isDaemon = true }
        }, { _, _ -> throw java.util.concurrent.RejectedExecutionException("busy") }).apply { allowCoreThreadTimeOut(true) }
        http.executor = pool
        http.start()
        synchronized(servers) { servers.add(http to pool) }
        return http
    }

    /**
     * Stops what [start] started: the HTTP servers (requests running get [STOP_SECONDS] to finish) and their threads.
     * Stopping only the HttpServer [start] returned is enough too: the idle threads end by themselves.
     */
    fun stop() {
        val all = synchronized(servers) { servers.toList().also { servers.clear() } }
        for ((h, pool) in all) {
            h.stop(STOP_SECONDS)
            pool.shutdown()
        }
    }

    private fun handle(ex: HttpExchange) {
        try {
            val path = ex.requestURI.path
            val method = ex.requestMethod
            // the token first: who has none gets its answer before a body is read (M22). The version only with it.
            val known = authorized(ex)
            if (path == "/health" && method == "GET" && !known) return send(ex, 200, JSONObject().put("ok", true))
            if (!known) return send(ex, 401, JSONObject().put("error", "token"))
            // the bridge takes no request bodies: read a little (so the request counts as complete) and refuse more
            val body = ex.requestBody.use { it.readNBytes(MAX_BODY + 1) }
            if (body.size > MAX_BODY) return send(ex, 413, JSONObject().put("error", "too_large"))
            if (path == "/health" && method == "GET") return send(ex, 200, JSONObject().put("ok", true).put("version", MonsterBusiness.VERSION))
            when {
                path == "/pull" && method == "POST" -> send(ex, 200, pull())
                path == "/customers" && method == "GET" -> send(ex, 200, synchronized(lock) { last } ?: pull())
                path == "/removed" && method == "GET" -> send(ex, 200, page(removedLog, query(ex)["after"]?.toLongOrNull() ?: 0))
                path == "/withdrawn" && method == "GET" -> send(ex, 200, page(withdrawnLog, query(ex)["after"]?.toLongOrNull() ?: 0))
                path == "/usage" && method == "GET" -> send(ex, 200, withClient { it.usage() })
                else -> send(ex, 404, JSONObject().put("error", "not_found"))
            }
        } catch (e: ApiException) {
            // the server's answer, e.g. 402 credit_low while the company's credit is overdrawn
            send(ex, if (e.status in 400..599) e.status else 502, JSONObject().put("error", e.code ?: "server"))
        } catch (e: Throwable) {
            // also an Error from data of others (a stack overflow, memory): this request fails, the bridge goes on (M7)
            if (e is VirtualMachineError && e !is StackOverflowError && e !is OutOfMemoryError) throw e
            System.err.println("monster-business bridge: " + (if (e is Exception) e.message ?: e.toString() else e.javaClass.name))
            try {
                send(ex, 500, JSONObject().put("error", "internal"))
            } catch (_: Exception) {
                // the answer had started already, or the connection is gone
            }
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
        val c = client ?: login().also { client = it }
        try {
            action(c)
        } catch (e: ApiException) {
            if (e.status != 401) throw e
            client = null
            action(login().also { client = it })
        }
    }

    /** The state for withdrawn values is kept in the state directory, whatever store the rollback mark uses. */
    private fun login(): MonsterBusiness = MonsterBusiness.login(apiKey, server).also { it.withdrawalState = FileMarks(state) }

    /**
     * Pulls, writes the removals and the withdrawn values into their logs (synced to disk), and only then confirms the
     * removals to the customers and saves the state for withdrawn values: nothing is confirmed before it is safe here.
     * A removal that is not confirmed comes again with the next pull and is not logged twice; withdrawn values come
     * again (and are logged again, with that pull's time) only if the state could not be saved.
     *
     * The same as POST /pull, for a program that runs the bridge inside itself; the server's errors come as
     * ApiException, an unreachable server as IOException. Works also without [start] (no HTTP).
     */
    fun pull(): JSONObject = withClient { c ->
        val pull = c.pull(false)
        val result = pull.toJson()
        append(removedLog, pull.removed.map { it.toJson() }) { e -> e.optString("userId") + "\u0000" + e.optString("at") + "\u0000" + e.optString("ref") }
        // the same value of the same pull only once (the time differs from pull to pull)
        append(withdrawnLog, pull.withdrawn.map { it.toJson() }) { e -> Json.canonical(JSONObject(e.toString()).also { it.remove("n"); it.remove("logged") }) }
        prune()
        try {
            c.confirmRemovals(pull)
        } catch (e: ApiException) {
            if (e.status == 401) throw e // logs in again and pulls once more (the logs have them already)
            System.err.println("monster-business bridge: not confirmed yet: " + (e.message ?: e.toString()))
        } catch (e: Exception) {
            System.err.println("monster-business bridge: not confirmed yet: " + (e.message ?: e.toString()))
        }
        last = result
        onPull?.let { listener ->
            try {
                listener(pull)
            } catch (e: Exception) {
                System.err.println("monster-business bridge: onPull: " + (e.message ?: e.toString()))
            }
        }
        result
    }

    // ------------------------------------------------------------------ the logs (removals, withdrawn values)

    /**
     * Appends [items] with the next numbers n and the time they are logged, skipping those whose [same] key is in the
     * log already.
     */
    private fun append(log: File, items: List<JSONObject>, same: (JSONObject) -> String) {
        if (items.isEmpty()) return
        val all = entries(log)
        val seen = all.map { same(it) }.toMutableSet()
        var n = last(log, all)
        val logged = now().toString()
        val lines = StringBuilder()
        for (e in items) {
            if (!seen.add(same(e))) continue
            lines.append(e.put("n", ++n).put("logged", logged).toString()).append('\n')
        }
        if (lines.isEmpty()) return
        // mode 600, appended and synced; never through a symbolic link
        val options = setOf(StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND, StandardOpenOption.SYNC, LinkOption.NOFOLLOW_LINKS)
        val channel = try {
            Files.newByteChannel(log.toPath(), options, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        } catch (_: UnsupportedOperationException) {
            Files.newByteChannel(log.toPath(), options)
        }
        channel.use { ch ->
            val buffer = ByteBuffer.wrap(lines.toString().toByteArray(Charsets.UTF_8))
            while (buffer.hasRemaining()) ch.write(buffer)
        }
    }

    /** The log's entries; a damaged line is skipped (and reported), it does not stop the others. */
    private fun entries(log: File): List<JSONObject> {
        val bytes = try {
            Files.newByteChannel(log.toPath(), setOf(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)).use { ch ->
                Channels.newInputStream(ch).readAllBytes()
            }
        } catch (_: NoSuchFileException) {
            return emptyList()
        }
        val out = ArrayList<JSONObject>()
        for (line in String(bytes, Charsets.UTF_8).split('\n')) {
            if (line.isBlank()) continue
            val e = try {
                JSONObject(line)
            } catch (_: Exception) {
                null
            }
            if (e == null || e.opt("n") !is Number) {
                System.err.println("monster-business bridge: a damaged line in ${log.name} is skipped")
                continue
            }
            out.add(e)
        }
        return out
    }

    private fun page(log: File, after: Long): JSONObject = synchronized(lock) {
        prune(log)
        val all = entries(log)
        JSONObject().put("entries", JSONArray(all.filter { it.optLong("n") > after })).put("last", last(log, all))
    }

    private fun lastFile(log: File) = File(log.parentFile, log.name.substringBefore('.') + ".last")

    /** The highest n given in [log]: the highest one in it, or the one kept when older entries were deleted. */
    private fun last(log: File, all: List<JSONObject>): Long {
        val kept = try {
            Files.newByteChannel(lastFile(log).toPath(), setOf(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)).use { ch ->
                String(Channels.newInputStream(ch).readAllBytes(), Charsets.UTF_8).trim().toLong()
            }
        } catch (_: NoSuchFileException) {
            0L
        } catch (_: NumberFormatException) {
            throw IllegalStateException("${lastFile(log)} is damaged; it must hold the highest n given in ${log.name}")
        }
        return maxOf(kept, all.maxOfOrNull { it.optLong("n") } ?: 0L)
    }

    /** Deletes the entries of both logs older than [RETENTION]. */
    private fun prune() {
        prune(removedLog)
        prune(withdrawnLog)
    }

    /**
     * Deletes the entries of [log] logged more than [RETENTION] ago, and damaged lines. An entry without a readable
     * `logged` time (written by version 1.3) gets the current time and is deleted 30 days later. The highest n is
     * kept in `<log>.last` first, so the numbers keep growing even when the log becomes empty.
     */
    private fun prune(log: File) {
        if (!Files.exists(log.toPath(), LinkOption.NOFOLLOW_LINKS)) return
        val text = Files.newByteChannel(log.toPath(), setOf(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)).use { ch ->
            String(Channels.newInputStream(ch).readAllBytes(), Charsets.UTF_8)
        }
        val all = entries(log)
        val now = now()
        val oldest = now.minus(RETENTION)
        var changed = all.size != text.split('\n').count { it.isNotBlank() } // damaged lines go
        val keep = ArrayList<JSONObject>()
        for (e in all) {
            val logged = try {
                Instant.parse(e.optString("logged"))
            } catch (_: Exception) {
                null
            }
            if (logged == null) {
                e.put("logged", now.toString())
                changed = true
            } else if (logged.isBefore(oldest)) {
                changed = true
                continue
            }
            keep.add(e)
        }
        if (!changed) return
        val last = last(log, all)
        if (last > 0) replace(lastFile(log), last.toString() + "\n")
        replace(log, keep.joinToString("") { it.toString() + "\n" })
    }

    /** Writes [file] anew: a new file (mode 600), synced, moved over the old one at once (a link is replaced, not followed). */
    private fun replace(file: File, text: String) {
        val tmp = File(file.parentFile, "." + file.name + "." + System.nanoTime())
        val options = setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, StandardOpenOption.SYNC, LinkOption.NOFOLLOW_LINKS)
        val channel = try {
            Files.newByteChannel(tmp.toPath(), options, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        } catch (_: UnsupportedOperationException) {
            Files.newByteChannel(tmp.toPath(), options)
        }
        try {
            channel.use { ch ->
                val buffer = ByteBuffer.wrap(text.toByteArray(Charsets.UTF_8))
                while (buffer.hasRemaining()) ch.write(buffer)
            }
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        } finally {
            Files.deleteIfExists(tmp.toPath())
        }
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

    companion object {
        /** How long the logs keep an entry: the deletion period of the business terms (clause 3.3). */
        @JvmField
        val RETENTION: Duration = Duration.ofDays(30)

        private const val THREADS = 8
        private const val QUEUE = 32
        private const val CONNECTIONS = 64
        private const val BACKLOG = 32
        private const val IDLE_SECONDS = 30L
        private const val STOP_SECONDS = 1
        private val THREAD_NUMBER = AtomicInteger()
        private const val REQUEST_SECONDS = 10
        private const val RESPONSE_SECONDS = 600
        private const val MAX_BODY = 65536
    }
}
