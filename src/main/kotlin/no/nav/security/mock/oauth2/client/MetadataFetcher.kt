package no.nav.security.mock.oauth2.client

import java.io.IOException
import java.io.InputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

private val TIMEOUT = Duration.ofSeconds(5)

/** The URL was refused or what it served cannot be used. An [IOException] instead means it could not be reached. */
internal class UnusableDocument(
    message: String,
) : RuntimeException(message)

/**
 * Fetches the JSON documents a client points the server to. Only https URLs on public addresses are fetched,
 * plus loopback addresses over http or https when [allowLoopback] is set. Redirects are not followed.
 */
internal class MetadataFetcher(
    private val allowLoopback: Boolean,
) {
    private val client by lazy {
        HttpClient
            .newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(TIMEOUT)
            .build()
    }

    fun fetch(
        url: String,
        maxBytes: Int,
    ): String {
        val uri = parseUri(url) ?: throw UnusableDocument("not a valid URL: $url")
        requireFetchable(uri)
        val request =
            HttpRequest
                .newBuilder(uri)
                .timeout(TIMEOUT)
                .header("Accept", "application/json")
                .build()
        val response =
            client
                .sendAsync(request, HttpResponse.BodyHandlers.ofInputStream())
                .await()
        return response.body().use { body -> body.closedOnTimeout { response.readJson(body, maxBytes) } }
    }

    private fun CompletableFuture<HttpResponse<InputStream>>.await(): HttpResponse<InputStream> =
        try {
            get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS)
        } catch (e: ExecutionException) {
            throw IOException(e.cause?.message ?: e.message, e)
        } catch (e: TimeoutException) {
            cancel(true)
            throw IOException("timed out", e)
        }

    // the request timeout ends with the response headers, so a body that stalls is closed to unblock the read
    private fun InputStream.closedOnTimeout(read: () -> String): String {
        val deadline = CompletableFuture<Unit>()
        deadline.orTimeout(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS).whenComplete { _, timeout -> if (timeout != null) close() }
        val result = runCatching(read)
        if (!deadline.complete(Unit)) throw IOException("timed out")
        return result.getOrThrow()
    }

    private fun HttpResponse<InputStream>.readJson(
        body: InputStream,
        maxBytes: Int,
    ): String {
        if (statusCode() != 200) throw UnusableDocument("expected status 200, got ${statusCode()}")
        val mediaType =
            headers()
                .firstValue("Content-Type")
                .orElse("")
                .substringBefore(';')
                .trim()
                .lowercase()
        if (mediaType != "application/json" && !(mediaType.startsWith("application/") && mediaType.endsWith("+json"))) {
            throw UnusableDocument("the document is not served as JSON")
        }
        val bytes = body.readNBytes(maxBytes + 1)
        if (bytes.size > maxBytes) throw UnusableDocument("the document is larger than $maxBytes bytes")
        return bytes.decodeToString()
    }

    private fun requireFetchable(uri: URI) {
        val scheme = uri.scheme?.lowercase()
        if (scheme != "https" && !(scheme == "http" && allowLoopback)) throw UnusableDocument("the URL must use https")
        val host = uri.host ?: throw UnusableDocument("the URL has no host")
        val addresses = InetAddress.getAllByName(host)
        val allowed =
            addresses.all { address ->
                if (address.isLoopbackAddress) allowLoopback else scheme == "https" && !address.isSpecialUse()
            }
        if (!allowed) throw UnusableDocument("the URL resolves to an address that may not be fetched")
    }
}

/** The special-purpose ranges of RFC 6890 and its registries. */
internal fun InetAddress.isSpecialUse(): Boolean {
    if (isAnyLocalAddress || isLoopbackAddress || isLinkLocalAddress || isSiteLocalAddress || isMulticastAddress) return true
    val bytes = address.map { it.toInt() and 0xff }
    val (first, second, third) = bytes
    return if (this is Inet4Address) {
        first == 0 ||
            first >= 240 ||
            (first == 100 && second in 64..127) ||
            (first == 192 && second == 0 && (third == 0 || third == 2)) ||
            (first == 192 && second == 88 && third == 99) ||
            (first == 198 && second in 18..19) ||
            (first == 198 && second == 51 && third == 100) ||
            (first == 203 && second == 0 && third == 113)
    } else {
        // only global unicast (2000::/3), without the protocol assignment, documentation and 6to4 blocks
        first and 0xe0 != 0x20 ||
            (first == 0x20 && second == 0x01 && (third < 0x02 || (third == 0x0d && bytes[3] == 0xb8))) ||
            (first == 0x20 && second == 0x02)
    }
}
