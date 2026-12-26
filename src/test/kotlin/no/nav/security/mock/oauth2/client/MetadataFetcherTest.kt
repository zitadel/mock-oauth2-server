package no.nav.security.mock.oauth2.client

import io.kotest.matchers.shouldBe
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import java.net.InetAddress

internal class MetadataFetcherTest {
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
