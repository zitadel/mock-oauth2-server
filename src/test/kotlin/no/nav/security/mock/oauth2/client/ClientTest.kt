package no.nav.security.mock.oauth2.client

import io.kotest.matchers.shouldBe
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import java.net.URI

internal class ClientTest {
    @ParameterizedTest
    @CsvSource(
        "http://127.0.0.1/cb?a=b%26c, http://127.0.0.1:5000/cb?a=b%26c, true",
        "http://127.0.0.1/cb?a=b%26c, http://127.0.0.1:5000/cb?a=b&c, false",
        "http://127.0.0.1/a%2Fb, http://127.0.0.1:5000/a%2Fb, true",
        "http://127.0.0.1/a%2Fb, http://127.0.0.1:5000/a/b, false",
        "http://127.0.0.1/cb, http://localhost:5000/cb, false",
    )
    fun `only the port of a loopback redirect_uri may differ`(
        registered: String,
        requested: String,
        allowed: Boolean,
    ) {
        val client = Client("app", mapOf("redirect_uris" to listOf(registered), "application_type" to "native"), setOf(AuthMethod.NONE))

        client.allowsRedirectUri(URI(requested)) shouldBe allowed
    }
}
