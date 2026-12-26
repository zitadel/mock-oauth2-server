package no.nav.security.mock.oauth2.client

import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.time.Duration

private val TIMEOUT = Duration.ofSeconds(5)

/** The URL was refused or what it served cannot be used. An [IOException] instead means it could not be reached. */
internal class UnusableDocument(
    message: String,
) : RuntimeException(message)

/**
 * Fetches the JSON documents a client points the server to. Only https URLs on public addresses are fetched,
 * plus loopback addresses over http or https when [allowLoopback] is set. Redirects are not followed, no proxy
 * is used, and the connection is only made to the addresses that were checked.
 */
internal class MetadataFetcher(
    private val allowLoopback: Boolean,
    private val resolve: (String) -> List<InetAddress> = { InetAddress.getAllByName(it).toList() },
) {
    private val client by lazy {
        OkHttpClient
            .Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .proxy(Proxy.NO_PROXY)
            .callTimeout(TIMEOUT)
            .build()
    }

    fun fetch(
        url: String,
        maxBytes: Int,
    ): String {
        val scheme = parseUri(url)?.scheme?.lowercase() ?: throw UnusableDocument("not a valid URL: $url")
        if (scheme != "https" && !(scheme == "http" && allowLoopback)) throw UnusableDocument("the URL must use https")
        // the host as the client that connects reads it, so that no other one is checked
        val target = url.toHttpUrlOrNull() ?: throw UnusableDocument("not a valid URL: $url")
        val request =
            Request
                .Builder()
                .url(target)
                .header("Accept", "application/json")
                .build()
        return client
            .newBuilder()
            .dns(pinned(target.host, checkedAddresses(target)))
            .build()
            .newCall(request)
            .execute()
            .use { it.readJson(maxBytes) }
    }

    private fun checkedAddresses(url: HttpUrl): List<InetAddress> {
        val addresses = resolve(url.host)
        val allowed =
            addresses.all { address ->
                if (address.isLoopbackAddress) allowLoopback else url.isHttps && !address.isSpecialUse()
            }
        if (!allowed) throw UnusableDocument("the URL resolves to an address that may not be fetched")
        return addresses
    }

    // a second lookup could answer differently, so the connection gets the checked answer
    private fun pinned(
        host: String,
        addresses: List<InetAddress>,
    ) = object : Dns {
        override fun lookup(hostname: String) = if (hostname == host) addresses else throw UnknownHostException(hostname)
    }

    private fun Response.readJson(maxBytes: Int): String {
        if (code != 200) throw UnusableDocument("expected status 200, got $code")
        val mediaType =
            header("Content-Type")
                .orEmpty()
                .substringBefore(';')
                .trim()
                .lowercase()
        if (mediaType != "application/json" && !(mediaType.startsWith("application/") && mediaType.endsWith("+json"))) {
            throw UnusableDocument("the document is not served as JSON")
        }
        val bytes = checkNotNull(body).byteStream().readNBytes(maxBytes + 1)
        if (bytes.size > maxBytes) throw UnusableDocument("the document is larger than $maxBytes bytes")
        return bytes.decodeToString()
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
