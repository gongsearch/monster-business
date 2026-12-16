package monster.mycontact.business

import monster.mycontact.android.api.ApiException
import monster.mycontact.android.e2e.Transport
import org.json.JSONException
import org.json.JSONObject
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap

/**
 * The server, over HTTPS (plain HTTP only for a development server on this machine). The session cookie is kept by
 * hand, as in the app: the server marks it Secure, which would keep it from a development server.
 */
internal class Http(baseUrl: String) : Transport {
    private val base = baseUrl.trimEnd('/')
    private val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(20)).followRedirects(HttpClient.Redirect.NEVER).build()
    private val cookies = ConcurrentHashMap<String, String>()

    init {
        val uri = URI.create(base)
        val local = uri.host == "localhost" || uri.host == "127.0.0.1" || uri.host == "[::1]"
        require(uri.scheme == "https" || (uri.scheme == "http" && local)) { "The server must be reached over https: $base" }
    }

    override fun post(path: String, body: JSONObject): JSONObject {
        val request = builder(path).header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body.toString())).build()
        val text = String(send(request), Charsets.UTF_8)
        return if (text.isBlank()) JSONObject() else monster.mycontact.android.e2e.Json.parse(text)
    }

    /** A GET (public JSON such as the attestation key). */
    fun get(path: String): ByteArray = send(builder(path).GET().build())

    private fun builder(path: String): HttpRequest.Builder {
        val b = HttpRequest.newBuilder(URI.create(base + path)).timeout(Duration.ofSeconds(60))
            .header("User-Agent", "monster-business/" + MonsterBusiness.VERSION).header("Accept", "application/json")
        if (cookies.isNotEmpty()) b.header("Cookie", cookies.entries.joinToString("; ") { it.key + "=" + it.value })
        return b
    }

    private fun send(request: HttpRequest): ByteArray {
        var attempt = 0
        while (true) {
            val response = try {
                client.send(request, HttpResponse.BodyHandlers.ofByteArray())
            } catch (e: java.io.IOException) {
                if (++attempt >= 3) throw e
                Thread.sleep(1000L * attempt)
                continue
            }
            // the server restarting (502/503): a few seconds
            if ((response.statusCode() == 502 || response.statusCode() == 503) && ++attempt < 3) {
                Thread.sleep(2000L * attempt)
                continue
            }
            for (set in response.headers().allValues("Set-Cookie")) {
                val pair = set.substringBefore(';')
                val name = pair.substringBefore('=').trim()
                if (name.isNotEmpty() && pair.contains('=')) cookies[name] = pair.substringAfter('=').trim()
            }
            val status = response.statusCode()
            if (status >= 400) {
                val text = String(response.body(), Charsets.UTF_8)
                val json = try { monster.mycontact.android.e2e.Json.parse(text) } catch (e: JSONException) { null }
                throw ApiException(status, json?.optString("error")?.ifEmpty { null }, json)
            }
            return response.body()
        }
    }
}
