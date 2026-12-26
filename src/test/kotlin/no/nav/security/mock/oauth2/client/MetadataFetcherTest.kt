package no.nav.security.mock.oauth2.client

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.longs.shouldBeLessThan
import io.kotest.matchers.shouldBe
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.TimeUnit

internal class MetadataFetcherTest {
    @Test
    fun `a body that stalls after the headers should time out`() {
        val server =
            MockWebServer().apply {
                enqueue(
                    MockResponse()
                        .setHeader("Content-Type", "application/json")
                        .setBody("{}")
                        .setBodyDelay(20, TimeUnit.SECONDS),
                )
                start()
            }
        val started = System.nanoTime()

        shouldThrow<IOException> { MetadataFetcher(allowLoopback = true).fetch("http://localhost:${server.port}/client.json", 1024) }

        TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - started) shouldBeLessThan 15
        runCatching { server.shutdown() }
    }

    @Test
    fun `the connection should go to the addresses that were checked`() {
        val server =
            MockWebServer().apply {
                enqueue(MockResponse().setHeader("Content-Type", "application/json").setBody("{}"))
                start()
            }
        var lookups = 0
        // the name has no DNS record, and a second lookup would answer with an address that may not be fetched
        val fetcher =
            MetadataFetcher(allowLoopback = true) {
                listOf(InetAddress.getByName(if (lookups++ == 0) "127.0.0.1" else "10.0.0.1"))
            }

        fetcher.fetch("http://client.invalid:${server.port}/client.json", 1024) shouldBe "{}"

        lookups shouldBe 1
        server.shutdown()
    }

    @ParameterizedTest
    @CsvSource(
        "127.0.0.1, true",
        "0.0.0.0, true",
        "10.1.2.3, true",
        "100.64.0.1, true",
        "169.254.169.254, true",
        "172.16.0.1, true",
        "192.168.0.1, true",
        "192.0.2.1, true",
        "198.18.0.1, true",
        "203.0.113.1, true",
        "240.0.0.1, true",
        "::1, true",
        "fe80::1, true",
        "fd00::1, true",
        "64:ff9b::a00:1, true",
        "2001:db8::1, true",
        "2002:a00:1::1, true",
        "93.184.216.34, false",
        "2606:4700:4700::1111, false",
    )
    fun `special-use addresses should not be fetched`(
        address: String,
        specialUse: Boolean,
    ) {
        InetAddress.getByName(address).isSpecialUse() shouldBe specialUse
    }
}
