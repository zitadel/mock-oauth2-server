package no.nav.security.mock.oauth2.e2e

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import io.kotest.assertions.asClue
import io.kotest.matchers.shouldBe
import no.nav.security.mock.oauth2.MockOAuth2Server
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.testutils.ClientAssertionType
import no.nav.security.mock.oauth2.testutils.authorizationCode
import no.nav.security.mock.oauth2.testutils.client
import no.nav.security.mock.oauth2.testutils.get
import no.nav.security.mock.oauth2.testutils.parse
import no.nav.security.mock.oauth2.testutils.tokenRequest
import no.nav.security.mock.oauth2.withMockOAuth2Server
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.junit.jupiter.params.provider.ValueSource
import tools.jackson.module.kotlin.jacksonObjectMapper
import java.time.Instant
import java.util.Date

private const val REDIRECT_URI = "https://app.example.com/callback"

class ClientIdMetadataDocumentIntegrationTest {
    private val client = client()

    // a new one each time, as a config holds an HTTP server that cannot be started twice
    private val config get() = OAuth2Config(clientIdMetadataDocument = true, clientMetadataAllowLoopback = true)
    private var response: (String) -> MockResponse = { json(document(it)) }
    private val documents: MockWebServer =
        MockWebServer().apply {
            dispatcher =
                object : Dispatcher() {
                    override fun dispatch(request: RecordedRequest): MockResponse = response(clientId(request.path!!))
                }
            start()
        }

    private fun clientId(path: String = "/client.json"): String = "http://localhost:${documents.port}$path"

    @AfterEach
    fun shutdown() = documents.shutdown()

    @Test
    fun `discovery should announce client id metadata documents only when enabled`() {
        withMockOAuth2Server(config) {
            client.get(wellKnownUrl("default")).parse<Map<String, Any>>().asClue {
                it["client_id_metadata_document_supported"] shouldBe true
                it["authorization_response_iss_parameter_supported"] shouldBe true
                it["registration_endpoint"] shouldBe null
                it["token_endpoint_auth_methods_supported"] shouldBe listOf("none", "client_secret_basic", "client_secret_post", "private_key_jwt")
            }
        }
        withMockOAuth2Server {
            client.get(wellKnownUrl("default")).parse<Map<String, Any>>()["client_id_metadata_document_supported"] shouldBe null
        }
    }

    @Test
    fun `a url client_id should be treated as any other unless enabled`() {
        withMockOAuth2Server {
            authorize(clientId(), "https://elsewhere.example.com/cb").code shouldBe 302
        }
        documents.requestCount shouldBe 0
    }

    @Test
    fun `a public client should complete the code flow and get the issuer`() {
        withMockOAuth2Server(config) {
            val authorization = authorize(clientId())

            authorization.headers["Location"]!!.toHttpUrl().queryParameter("iss") shouldBe issuerUrl("default").toString()
            redeem(clientId(), authorization.authorizationCode!!).code shouldBe 200
        }
    }

    @Test
    fun `a public client that sends client authentication should be rejected`() {
        withMockOAuth2Server(config) {
            val code = authorize(clientId()).authorizationCode!!

            redeem(clientId(), code, mapOf("client_secret" to "secret")).code shouldBe 401
        }
    }

    @Test
    fun `an unregistered redirect_uri should be rejected without a redirect`() {
        withMockOAuth2Server(config) {
            authorize(clientId(), "https://evil.example.com/cb").asClue {
                it.code shouldBe 400
                it.headers["Location"] shouldBe null
            }
        }
    }

    @Test
    fun `private_key_jwt with a jwks_uri should be required and verified`() {
        val key = RSAKeyGenerator(2048).keyID("k1").generate()
        response = {
            if (it.endsWith("/jwks")) {
                json(mapOf("keys" to listOf(key.toPublicJWK().toJSONObject())))
            } else {
                json(document(it) + mapOf("token_endpoint_auth_method" to "private_key_jwt", "jwks_uri" to clientId("/jwks")))
            }
        }
        withMockOAuth2Server(config) {
            val code = authorize(clientId()).authorizationCode!!

            redeem(clientId(), code).code shouldBe 401
            redeem(clientId(), code, assertion(clientId(), RSAKeyGenerator(2048).generate())).code shouldBe 401
            redeem(clientId(), code, assertion(clientId(), key)).code shouldBe 200
        }
    }

    @Test
    fun `a metadata document client should be able to use the device_code grant when it is enabled`() {
        response = { json(document(it) + mapOf("grant_types" to listOf("urn:ietf:params:oauth:grant-type:device_code"))) }
        val enabled = OAuth2Config(clientIdMetadataDocument = true, clientMetadataAllowLoopback = true, deviceAuthorizationGrant = true)
        withMockOAuth2Server(enabled) {
            val device =
                client
                    .tokenRequest(url("/default/device_authorization"), mapOf("client_id" to clientId()))
                    .parse<Map<String, Any>>()
            client.get((device["verification_uri_complete"] as String).toHttpUrl()).close()

            client
                .tokenRequest(
                    tokenEndpointUrl("default"),
                    mapOf(
                        "grant_type" to "urn:ietf:params:oauth:grant-type:device_code",
                        "device_code" to device["device_code"] as String,
                        "client_id" to clientId(),
                    ),
                ).code shouldBe 200
        }
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            """{"client_id":"https://other.example.com/client"}""",
            """{"client_secret":"secret"}""",
            """{"token_endpoint_auth_method":"client_secret_basic"}""",
            """{"token_endpoint_auth_methods_supported":["none","client_secret_post"]}""",
            """{"token_endpoint_auth_method":"private_key_jwt"}""",
            """{"token_endpoint_auth_method":"tls_client_auth"}""",
            """{"redirect_uris":[]}""",
            """{"grant_types":["implicit"]}""",
            """{"response_types":["token"]}""",
            """{"jwks":{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}}""",
            """{"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://app.example.com/jwks","token_endpoint_auth_signing_alg":"HS256"}""",
        ],
    )
    fun `an invalid document should be rejected`(overrides: String) {
        response =
            { json(document(it) + jacksonObjectMapper().readValue(overrides, Map::class.java).entries.associate { (name, value) -> "$name" to value!! }) }

        assertRejected()
    }

    @Test
    fun `a document that is not found, redirected, not json or too large should be rejected`() {
        listOf<(String) -> MockResponse>(
            { MockResponse().setResponseCode(404) },
            { MockResponse().setResponseCode(302).setHeader("Location", clientId("/other")) },
            { json(document(it)).setHeader("Content-Type", "text/html") },
            { MockResponse().setHeader("Content-Type", "application/json").setBody("not json") },
            { json(document(it) + mapOf("client_name" to "x".repeat(6000))) },
        ).forEach {
            response = it
            assertRejected()
        }
    }

    @ParameterizedTest
    @CsvSource(
        "http://localhost:{port}",
        "http://localhost:{port}/",
        "http://localhost:{port}/a/../client.json",
        "http://user@localhost:{port}/client.json",
        "http://localhost:{port}/client.json#fragment",
        "http://example.com/client.json",
        "https://10.0.0.1/client.json",
        "https://169.254.169.254/client.json",
    )
    fun `a client_id url that is not allowed should not be fetched`(clientId: String) {
        withMockOAuth2Server(config) {
            authorize(clientId.replace("{port}", "${documents.port}")).code shouldBe 401
        }
        documents.requestCount shouldBe 0
    }

    @Test
    fun `loopback should not be fetched unless allowed`() {
        withMockOAuth2Server(OAuth2Config(clientIdMetadataDocument = true)) {
            authorize(clientId()).code shouldBe 401
        }
        documents.requestCount shouldBe 0
    }

    @Test
    fun `a document that cannot be fetched should be reported as temporarily unavailable`() {
        val unreachable = clientId()
        documents.shutdown()

        withMockOAuth2Server(config) {
            authorize(unreachable).asClue {
                it.code shouldBe 503
                it.headers["Location"] shouldBe null
            }
        }
    }

    private fun assertRejected() {
        withMockOAuth2Server(config) {
            authorize(clientId()).asClue {
                it.code shouldBe 401
                it.parse<Map<String, Any>>()["error"] shouldBe "invalid_client"
            }
        }
    }

    private fun document(clientId: String): Map<String, Any> = mapOf("client_id" to clientId, "client_name" to "app", "redirect_uris" to listOf(REDIRECT_URI))

    private fun json(body: Map<String, Any>): MockResponse =
        MockResponse()
            .setHeader("Content-Type", "application/json")
            .setBody(jacksonObjectMapper().writeValueAsString(body))

    private fun MockOAuth2Server.authorize(
        clientId: String,
        redirectUri: String = REDIRECT_URI,
    ) = client.get(
        authorizationEndpointUrl("default"),
        parameters = mapOf("client_id" to clientId, "response_type" to "code", "redirect_uri" to redirectUri, "scope" to "openid"),
    )

    private fun MockOAuth2Server.redeem(
        clientId: String,
        code: String,
        parameters: Map<String, String> = emptyMap(),
    ) = client.tokenRequest(
        tokenEndpointUrl("default"),
        mapOf("grant_type" to "authorization_code", "code" to code, "redirect_uri" to REDIRECT_URI, "client_id" to clientId) + parameters,
    )

    private fun MockOAuth2Server.assertion(
        clientId: String,
        key: RSAKey,
    ): Map<String, String> {
        val claims =
            JWTClaimsSet
                .Builder()
                .issuer(clientId)
                .subject(clientId)
                .audience(issuerUrl("default").toString())
                .expirationTime(Date.from(Instant.now().plusSeconds(60)))
                .build()
        val jwt = SignedJWT(JWSHeader.Builder(JWSAlgorithm.RS256).build(), claims).apply { sign(RSASSASigner(key)) }
        return mapOf("client_assertion_type" to ClientAssertionType.JWT_BEARER, "client_assertion" to jwt.serialize())
    }
}
