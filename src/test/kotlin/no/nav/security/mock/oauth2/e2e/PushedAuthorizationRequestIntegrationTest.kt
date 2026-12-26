package no.nav.security.mock.oauth2.e2e

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.oauth2.sdk.pkce.CodeChallenge
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier
import io.kotest.assertions.asClue
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldStartWith
import no.nav.security.mock.oauth2.MockOAuth2Server
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.testutils.ClientAssertionType
import no.nav.security.mock.oauth2.testutils.authorizationCode
import no.nav.security.mock.oauth2.testutils.client
import no.nav.security.mock.oauth2.testutils.dpopKey
import no.nav.security.mock.oauth2.testutils.dpopProof
import no.nav.security.mock.oauth2.testutils.get
import no.nav.security.mock.oauth2.testutils.parse
import no.nav.security.mock.oauth2.testutils.post
import no.nav.security.mock.oauth2.testutils.thumbprint
import no.nav.security.mock.oauth2.testutils.toTokenResponse
import no.nav.security.mock.oauth2.testutils.tokenRequest
import no.nav.security.mock.oauth2.token.OAuth2TokenProvider
import no.nav.security.mock.oauth2.withMockOAuth2Server
import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.junit.jupiter.params.provider.ValueSource
import java.time.Instant
import java.util.Date

class PushedAuthorizationRequestIntegrationTest {
    private val client = client()
    private val enabled = OAuth2Config(pushedAuthorizationRequests = true)
    private val interactive = OAuth2Config(pushedAuthorizationRequests = true, interactiveLogin = true)

    @Test
    fun `pushed request should be answered with 201, a request_uri and its lifetime`() {
        withMockOAuth2Server(enabled) {
            client.post(pushedAuthorizationRequestUrl("default"), pushedParameters()).use {
                it.code shouldBe 201
                it.headers["Cache-Control"] shouldBe "no-store"
                it.parse<Map<String, Any>>().asClue { body ->
                    body["request_uri"].toString() shouldStartWith "urn:ietf:params:oauth:request_uri:"
                    body["expires_in"] shouldBe 600
                }
            }
        }
    }

    @Test
    fun `authorization with a request_uri should use the pushed parameters and ignore those in the query`() {
        withMockOAuth2Server(enabled) {
            val verifier = CodeVerifier()
            val requestUri =
                push(
                    "code_challenge" to CodeChallenge.compute(CodeChallengeMethod.S256, verifier).value,
                    "code_challenge_method" to "S256",
                )
            val response = client.get(authorizeUrl(requestUri, "redirect_uri" to "http://attacker", "state" to "other"))

            val location = response.use { checkNotNull(it.header("Location")).toHttpUrl() }
            location.host shouldBe "mycallback"
            location.queryParameter("state") shouldBe "s1"

            client
                .tokenRequest(
                    tokenEndpointUrl("default"),
                    mapOf(
                        "grant_type" to "authorization_code",
                        "client_id" to "client1",
                        "code" to checkNotNull(location.queryParameter("code")),
                        "redirect_uri" to "http://mycallback",
                        "code_verifier" to verifier.value,
                    ),
                ).toTokenResponse()
                .status shouldBe 200
        }
    }

    @Test
    fun `request_uri should only be usable once`() {
        withMockOAuth2Server(enabled) {
            val requestUri = push()

            client.get(authorizeUrl(requestUri)).use { it.authorizationCode shouldNotBe null }
            client.get(authorizeUrl(requestUri)).use { it.shouldBeJsonError("invalid_request_uri") }
        }
    }

    @Test
    fun `request_uri should be rejected once it has expired`() {
        var now = Instant.parse("2026-01-01T00:00:00Z")
        val config =
            OAuth2Config(
                tokenProvider = OAuth2TokenProvider(timeProvider = { now }),
                pushedAuthorizationRequests = true,
                pushedAuthorizationRequestExpiry = 30,
            )
        withMockOAuth2Server(config) {
            val requestUri = push()
            now = now.plusSeconds(30)

            client.get(authorizeUrl(requestUri)).use { it.shouldBeJsonError("invalid_request_uri") }
        }
    }

    @ParameterizedTest
    @CsvSource("default, client2", "other, client1")
    fun `request_uri should be rejected for another client or issuer without being used up`(
        issuerId: String,
        clientId: String,
    ) {
        withMockOAuth2Server(enabled) {
            val requestUri = push()

            client.get(authorizeUrl(requestUri, "client_id" to clientId, issuerId = issuerId)).use { it.shouldBeJsonError("invalid_request_uri") }
            client.get(authorizeUrl(requestUri)).use { it.authorizationCode shouldNotBe null }
        }
    }

    @Test
    fun `authorization with a request_uri and no client_id should be rejected`() {
        withMockOAuth2Server(enabled) {
            client.get(authorizeUrl(push(), "client_id" to null)).use { it.shouldBeJsonError("invalid_request") }
        }
    }

    @Test
    fun `authorization with both request and request_uri should be rejected`() {
        withMockOAuth2Server(enabled) {
            client.get(authorizeUrl(push(), "request" to "a.b.c")).use { it.shouldBeJsonError("invalid_request") }
        }
    }

    @Test
    fun `unknown request_uri should be redirected as invalid_request_uri when the query has a redirect_uri`() {
        withMockOAuth2Server(enabled) {
            client
                .get(authorizeUrl("urn:ietf:params:oauth:request_uri:unknown", "redirect_uri" to "http://mycallback"))
                .use {
                    val location = checkNotNull(it.header("Location")).toHttpUrl()
                    location.queryParameter("error") shouldBe "invalid_request_uri"
                }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = ["urn:example:request", "https://client.example.com/request.jwt"])
    fun `request_uri that the server did not issue should still not be supported`(requestUri: String) {
        withMockOAuth2Server(enabled) {
            client.get(authorizeUrl(requestUri)).use { it.shouldBeJsonError("request_uri_not_supported") }
        }
    }

    @Test
    fun `interactive login should show the login page and use up the request_uri on submit`() {
        withMockOAuth2Server(interactive) {
            val url = authorizeUrl(push())

            client.get(url).use { it.body.string() shouldContain "<form" }
            client.get(url).use { it.code shouldBe 200 }
            client.post(url, mapOf("username" to "foo")).use { it.authorizationCode shouldNotBe null }
            client.post(url, mapOf("username" to "foo")).use { it.shouldBeJsonError("invalid_request_uri") }
        }
    }

    @Test
    fun `login error should be redirected to the pushed redirect_uri with the pushed state`() {
        withMockOAuth2Server(interactive) {
            client.post(authorizeUrl(push()), emptyMap()).use {
                val location = checkNotNull(it.header("Location")).toHttpUrl()
                location.host shouldBe "mycallback"
                location.queryParameter("error") shouldBe "invalid_request"
                location.queryParameter("state") shouldBe "s1"
            }
        }
    }

    @Test
    fun `prompt=none with interactive login should redirect login_required and use up the request_uri`() {
        withMockOAuth2Server(interactive) {
            val url = authorizeUrl(push("scope" to "openid", "prompt" to "none"))

            client.get(url).use {
                checkNotNull(it.header("Location")).toHttpUrl().queryParameter("error") shouldBe "login_required"
            }
            client.get(url).use { it.shouldBeJsonError("invalid_request_uri") }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = [true, false])
    fun `authorization request with a request_uri sent with post should be accepted`(interactiveLogin: Boolean) {
        withMockOAuth2Server(OAuth2Config(pushedAuthorizationRequests = true, interactiveLogin = interactiveLogin)) {
            val parameters = mapOf("client_id" to "client1", "request_uri" to push())

            client.post(authorizationEndpointUrl("default"), parameters).use {
                if (interactiveLogin) {
                    it.code shouldBe 303
                    checkNotNull(it.header("Location")).toHttpUrl().queryParameter("request_uri") shouldBe parameters["request_uri"]
                } else {
                    it.authorizationCode shouldNotBe null
                }
            }
        }
    }

    @Test
    fun `client authenticated with basic authentication should be able to push a request`() {
        withMockOAuth2Server(enabled) {
            client
                .tokenRequest(pushedAuthorizationRequestUrl("default"), "client1" to "secret", pushedParameters())
                .use { it.code shouldBe 201 }
        }
    }

    @Test
    fun `push without any client identification should be rejected with invalid_client`() {
        withMockOAuth2Server(enabled) {
            client.post(pushedAuthorizationRequestUrl("default"), pushedParameters("client_id" to null)).use {
                it.code shouldBe 401
                it.parse<Map<String, Any>>()["error"] shouldBe "invalid_client"
            }
        }
    }

    @Test
    fun `push with a client_id other than the authenticated client should be rejected`() {
        withMockOAuth2Server(enabled) {
            client
                .tokenRequest(pushedAuthorizationRequestUrl("default"), "client2" to "secret", pushedParameters())
                .use { it.shouldBeJsonError("invalid_request") }
        }
    }

    @ParameterizedTest
    @CsvSource(
        "request_uri, urn:example:request, invalid_request",
        "request, a.b.c, request_not_supported",
        "response_type, token, unsupported_response_type",
        "redirect_uri, relative, invalid_request",
        "response_mode, bogus, invalid_request",
        "code_challenge_method, S512, invalid_request",
    )
    fun `invalid pushed request should be answered with a JSON error instead of a redirect`(
        name: String,
        value: String,
        error: String,
    ) {
        withMockOAuth2Server(enabled) {
            client
                .post(pushedAuthorizationRequestUrl("default"), pushedParameters("code_challenge" to "abc", name to value))
                .use { it.shouldBeJsonError(error) }
        }
    }

    @Test
    fun `pushed request endpoint should only accept post`() {
        withMockOAuth2Server(enabled) {
            client.get(pushedAuthorizationRequestUrl("default")).use { it.code shouldBe 405 }
        }
    }

    @Test
    fun `pushed request endpoint should not exist by default`() {
        withMockOAuth2Server {
            client.post(pushedAuthorizationRequestUrl("default"), pushedParameters()).use { it.code shouldBe 404 }
        }
    }

    @Test
    fun `a registered client should have to authenticate and use a registered redirect_uri`() {
        withMockOAuth2Server(OAuth2Config(pushedAuthorizationRequests = true, dynamicClientRegistration = true)) {
            val registered =
                client
                    .newCall(
                        Request
                            .Builder()
                            .url(url("/default/register"))
                            .post("""{"redirect_uris":["http://mycallback"]}""".toRequestBody("application/json".toMediaType()))
                            .build(),
                    ).execute()
                    .parse<Map<String, Any>>()
            val id = registered["client_id"].toString()
            val secret = registered["client_secret"].toString()
            val parameters = pushedParameters("client_id" to id, "client_secret" to null)
            val url = pushedAuthorizationRequestUrl("default")

            client.tokenRequest(url, id to "wrong", parameters).use { it.shouldBeInvalidClient() }
            client.post(url, parameters).use { it.shouldBeInvalidClient() }
            client.tokenRequest(url, id to secret, parameters + ("redirect_uri" to "http://elsewhere")).use { it.shouldBeJsonError("invalid_request") }
            client.tokenRequest(url, id to secret, parameters).use { it.code shouldBe 201 }
        }
    }

    @Test
    fun `a client identified by a metadata document should be held to the document`() {
        val documents = MockWebServer().apply { start() }
        val id = "http://localhost:${documents.port}/client.json"
        documents.dispatcher =
            object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse =
                    MockResponse()
                        .setHeader("Content-Type", "application/json")
                        .setBody("""{"client_id":"$id","client_name":"app","redirect_uris":["http://mycallback"]}""")
            }
        val config = OAuth2Config(pushedAuthorizationRequests = true, clientIdMetadataDocument = true, clientMetadataAllowLoopback = true)
        try {
            withMockOAuth2Server(config) {
                val url = pushedAuthorizationRequestUrl("default")
                val parameters = pushedParameters("client_id" to id, "client_secret" to null) + ("client_id" to id)

                client.post(url, parameters + ("client_secret" to "secret")).use { it.shouldBeInvalidClient() }
                client.post(url, parameters + ("redirect_uri" to "http://elsewhere")).use { it.shouldBeJsonError("invalid_request") }
                client.post(url, parameters).use { it.code shouldBe 201 }
            }
        } finally {
            documents.shutdown()
        }
    }

    @Test
    fun `a client assertion should be verified when the client has registered keys`() {
        val key = RSAKeyGenerator(2048).generate()
        val config = OAuth2Config(pushedAuthorizationRequests = true, clientAssertionKeys = mapOf("client1" to JWKSet(key.toPublicJWK())))
        withMockOAuth2Server(config) {
            fun push(signingKey: RSAKey): Response {
                val assertion =
                    signed(
                        signingKey,
                        JWTClaimsSet
                            .Builder()
                            .issuer("client1")
                            .subject("client1")
                            .audience(issuerUrl("default").toString())
                            .expirationTime(Date.from(Instant.now().plusSeconds(60)))
                            .build(),
                    )
                return client.post(
                    pushedAuthorizationRequestUrl("default"),
                    pushedParameters("client_secret" to null) +
                        mapOf("client_assertion_type" to ClientAssertionType.JWT_BEARER, "client_assertion" to assertion),
                )
            }

            push(RSAKeyGenerator(2048).generate()).use { it.shouldBeInvalidClient() }
            push(key).use { it.code shouldBe 201 }
        }
    }

    @Test
    fun `a signed request object should be accepted in a pushed request`() {
        val key = RSAKeyGenerator(2048).generate()
        val config = OAuth2Config(pushedAuthorizationRequests = true, requestObjectKeys = mapOf("client1" to JWKSet(key.toPublicJWK())))
        withMockOAuth2Server(config) {
            val claims =
                JWTClaimsSet
                    .Builder()
                    .claim("client_id", "client1")
                    .claim("response_type", "code")
                    .claim("redirect_uri", "http://mycallback")
                    .claim("state", "signed")
                    .build()
            // client_id is only in the Basic authentication
            val requestUri =
                client
                    .tokenRequest(pushedAuthorizationRequestUrl("default"), "client1" to "secret", mapOf("request" to signed(key, claims)))
                    .use {
                        it.code shouldBe 201
                        it.parse<Map<String, Any>>()["request_uri"].toString()
                    }

            client.get(authorizeUrl(requestUri)).use {
                checkNotNull(it.header("Location")).toHttpUrl().queryParameter("state") shouldBe "signed"
            }
        }
    }

    @Test
    fun `a DPoP proof sent with the pushed request should bind the code to its key`() {
        val key = dpopKey()
        withMockOAuth2Server(OAuth2Config(pushedAuthorizationRequests = true, dpop = true)) {
            fun exchange(proofKey: ECKey?): Int {
                val url = pushedAuthorizationRequestUrl("default")
                val requestUri =
                    client
                        .tokenRequest(url, Headers.headersOf("DPoP", dpopProof(key, url)), pushedParameters())
                        .use { it.parse<Map<String, Any>>()["request_uri"].toString() }
                val code = client.get(authorizeUrl(requestUri)).use { checkNotNull(it.authorizationCode) }
                val tokenUrl = tokenEndpointUrl("default")
                return client
                    .tokenRequest(
                        tokenUrl,
                        proofKey?.let { Headers.headersOf("DPoP", dpopProof(it, tokenUrl)) } ?: Headers.headersOf(),
                        mapOf("grant_type" to "authorization_code", "client_id" to "client1", "code" to code, "redirect_uri" to "http://mycallback"),
                    ).use { it.code }
            }

            exchange(null) shouldBe 400
            exchange(dpopKey()) shouldBe 400
            exchange(key) shouldBe 200
        }
    }

    @Test
    fun `a DPoP proof for another key than dpop_jkt should be refused`() {
        withMockOAuth2Server(OAuth2Config(pushedAuthorizationRequests = true, dpop = true)) {
            val url = pushedAuthorizationRequestUrl("default")

            client
                .tokenRequest(url, Headers.headersOf("DPoP", dpopProof(dpopKey(), url)), pushedParameters("dpop_jkt" to dpopKey().thumbprint))
                .use { it.shouldBeJsonError("invalid_request") }
            client.tokenRequest(url, Headers.headersOf("DPoP", "nonsense"), pushedParameters()).use { it.shouldBeJsonError("invalid_dpop_proof") }
        }
    }

    private fun signed(
        key: RSAKey,
        claims: JWTClaimsSet,
    ): String = SignedJWT(JWSHeader(JWSAlgorithm.RS256), claims).apply { sign(RSASSASigner(key)) }.serialize()

    private fun Response.shouldBeInvalidClient() {
        code shouldBe 401
        parse<Map<String, Any>>()["error"] shouldBe "invalid_client"
    }

    private fun pushedParameters(vararg overrides: Pair<String, String?>): Map<String, String> =
        linkedMapOf<String, String?>(
            "client_id" to "client1",
            "client_secret" to "secret",
            "response_type" to "code",
            "redirect_uri" to "http://mycallback",
            "state" to "s1",
        ).apply { putAll(overrides) }
            .mapNotNull { (key, value) -> value?.let { key to it } }
            .toMap()
            .let { if (it["client_id"] == null) it - "client_secret" else it }

    private fun MockOAuth2Server.push(vararg overrides: Pair<String, String?>): String =
        client
            .post(pushedAuthorizationRequestUrl("default"), pushedParameters(*overrides))
            .use { it.parse<Map<String, Any>>()["request_uri"].toString() }

    private fun MockOAuth2Server.authorizeUrl(
        requestUri: String,
        vararg overrides: Pair<String, String?>,
        issuerId: String = "default",
    ): HttpUrl =
        authorizationEndpointUrl(issuerId)
            .newBuilder()
            .apply {
                linkedMapOf<String, String?>("client_id" to "client1", "request_uri" to requestUri)
                    .apply { putAll(overrides) }
                    .forEach { (key, value) -> if (value != null) addQueryParameter(key, value) }
            }.build()

    private fun Response.shouldBeJsonError(error: String) {
        header("Location") shouldBe null
        code shouldBe 400
        parse<Map<String, Any>>()["error"] shouldBe error
    }
}
