package no.nav.security.mock.oauth2.e2e

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSSigner
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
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
import no.nav.security.mock.oauth2.testutils.get
import no.nav.security.mock.oauth2.testutils.parse
import no.nav.security.mock.oauth2.testutils.tokenRequest
import no.nav.security.mock.oauth2.token.OAuth2TokenProvider
import no.nav.security.mock.oauth2.withMockOAuth2Server
import okhttp3.Credentials
import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import tools.jackson.module.kotlin.jacksonObjectMapper
import java.time.Instant
import java.util.Date

private const val REDIRECT_URI = "https://app.example.com/callback"
private const val DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"

class ClientRegistrationIntegrationTest {
    private val client = client()
    private val config = OAuth2Config(dynamicClientRegistration = true)

    @Test
    fun `registration endpoint should be off and unannounced by default`() {
        withMockOAuth2Server {
            register(mapOf("redirect_uris" to listOf(REDIRECT_URI))).code shouldBe 404
            client.get(wellKnownUrl("default")).parse<Map<String, Any>>()["registration_endpoint"] shouldBe null
        }
    }

    @Test
    fun `discovery should announce the registration endpoint`() {
        withMockOAuth2Server(config) {
            val metadata = client.get(wellKnownUrl("default")).parse<Map<String, Any>>()

            metadata["registration_endpoint"] shouldBe url("/default/register").toString()
            metadata["token_endpoint_auth_methods_supported"] shouldNotBe null
        }
    }

    @Test
    fun `registration should return the client information with defaults applied`() {
        withMockOAuth2Server(config) {
            val response = register(mapOf("redirect_uris" to listOf(REDIRECT_URI), "client_name#nb" to "Klient", "unknown" to "dropped"))

            response.code shouldBe 201
            response.headers["Cache-Control"] shouldBe "no-store"
            response.parse<Map<String, Any>>().asClue {
                it["client_secret"] shouldNotBe null
                it["client_secret_expires_at"] shouldBe 0
                it["registration_access_token"] shouldNotBe null
                it["registration_client_uri"] shouldBe url("/default/register/${it["client_id"]}").toString()
                it["token_endpoint_auth_method"] shouldBe "client_secret_basic"
                it["grant_types"] shouldBe listOf("authorization_code")
                it["response_types"] shouldBe listOf("code")
                it["application_type"] shouldBe "web"
                it["id_token_signed_response_alg"] shouldBe "RS256"
                it["client_name#nb"] shouldBe "Klient"
                it["unknown"] shouldBe null
            }
        }
    }

    @ParameterizedTest
    @CsvSource(
        delimiter = '|',
        textBlock = """
        {} | invalid_redirect_uri
        {"redirect_uris":["/relative"]} | invalid_redirect_uri
        {"redirect_uris":["https://a.example/cb#fragment"]} | invalid_redirect_uri
        {"redirect_uris":["javascript:alert(1)"]} | invalid_redirect_uri
        {"redirect_uris":["https://a.example/cb"],"application_type":"native"} | invalid_redirect_uri
        {"redirect_uris":"https://a.example/cb"} | invalid_client_metadata
        {"redirect_uris":["https://a.example/cb"],"grant_types":["implicit"]} | invalid_client_metadata
        {"redirect_uris":["https://a.example/cb"],"response_types":["token"]} | invalid_client_metadata
        {"grant_types":["client_credentials"],"response_types":["code"]} | invalid_client_metadata
        {"grant_types":["client_credentials"],"token_endpoint_auth_method":"none"} | invalid_client_metadata
        {"grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt"} | invalid_client_metadata
        {"grant_types":["client_credentials"],"token_endpoint_auth_method":"tls_client_auth"} | invalid_client_metadata
        {"grant_types":["client_credentials"],"jwks":{"keys":[]}} | invalid_client_metadata
        {"grant_types":["client_credentials"],"jwks":{"keys":[]},"jwks_uri":"https://a.example/jwks"} | invalid_client_metadata
        {"grant_types":["client_credentials"],"jwks":{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}} | invalid_client_metadata
        {"grant_types":["client_credentials"],"subject_type":"pairwise"} | invalid_client_metadata
        {"grant_types":["client_credentials"],"id_token_signed_response_alg":"none"} | invalid_client_metadata
        {"grant_types":["client_credentials"],"userinfo_signed_response_alg":"RS256"} | invalid_client_metadata
        {"grant_types":["client_credentials"],"initiate_login_uri":"http://a.example"} | invalid_client_metadata
        {"grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_signing_alg":"HS256","jwks":{"keys":[{"kty":"RSA","e":"AQAB","n":"sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw"}]}} | invalid_client_metadata
        {"grant_types":["client_credentials"],"token_endpoint_auth_method":"client_secret_jwt","token_endpoint_auth_signing_alg":"RS256"} | invalid_client_metadata
        [] | invalid_client_metadata""",
    )
    fun `invalid client metadata should be rejected`(
        body: String,
        error: String,
    ) {
        withMockOAuth2Server(config) {
            val response = registerJson(body)

            response.code shouldBe 400
            response.parse<Map<String, Any>>()["error"] shouldBe error
        }
    }

    @Test
    fun `registration should require a json content type`() {
        withMockOAuth2Server(config) {
            val request =
                Request
                    .Builder()
                    .url(url("/default/register"))
                    .post("{}".toRequestBody("text/plain".toMediaType()))
                    .build()

            client.newCall(request).execute().code shouldBe 400
        }
    }

    @Test
    fun `a registered client should complete the code flow with its secret`() {
        withMockOAuth2Server(config) {
            val registration = registered()

            val response = redeem(registration, authorize(registration).authorizationCode!!, basic(registration))

            response.code shouldBe 200
        }
    }

    @Test
    fun `token requests without the right credentials should be rejected`() {
        withMockOAuth2Server(config) {
            val registration = registered()
            val code = authorize(registration).authorizationCode!!

            redeem(registration, code).code shouldBe 401
            redeem(registration, code, Headers.headersOf("Authorization", Credentials.basic(registration.id, "wrong"))).code shouldBe 401
            redeem(registration, code, parameters = mapOf("client_secret" to registration.secret)).code shouldBe 401
            redeem(registration, code, basic(registration)).code shouldBe 200
        }
    }

    @Test
    fun `client_secret_post should be accepted when registered`() {
        withMockOAuth2Server(config) {
            val registration = registered("token_endpoint_auth_method" to "client_secret_post")
            val code = authorize(registration).authorizationCode!!

            redeem(registration, code, parameters = mapOf("client_secret" to registration.secret)).code shouldBe 200
        }
    }

    @Test
    fun `client_secret_jwt should verify the signature`() {
        withMockOAuth2Server(config) {
            val registration = registered("token_endpoint_auth_method" to "client_secret_jwt")
            val code = authorize(registration).authorizationCode!!

            fun redeemWith(signer: JWSSigner) = redeem(registration, code, parameters = assertion(registration.id, JWSAlgorithm.HS256, signer))

            redeemWith(MACSigner("x".repeat(64))).code shouldBe 401
            redeemWith(MACSigner(registration.secret)).code shouldBe 200
        }
    }

    @Test
    fun `private_key_jwt should verify the signature with the registered key`() {
        val key = RSAKeyGenerator(2048).keyID("k1").generate()
        withMockOAuth2Server(config) {
            val registration =
                registered(
                    "token_endpoint_auth_method" to "private_key_jwt",
                    "jwks" to mapOf("keys" to listOf(key.toPublicJWK().toJSONObject())),
                )
            val code = authorize(registration).authorizationCode!!

            fun redeemWith(signingKey: com.nimbusds.jose.jwk.RSAKey) =
                redeem(registration, code, parameters = assertion(registration.id, JWSAlgorithm.RS256, RSASSASigner(signingKey)))

            redeemWith(RSAKeyGenerator(2048).generate()).code shouldBe 401
            redeemWith(key).code shouldBe 200
        }
    }

    @Test
    fun `a registered client should be able to use the device_code grant when it is enabled`() {
        withMockOAuth2Server(OAuth2Config(dynamicClientRegistration = true, deviceAuthorizationGrant = true)) {
            val registration = registered("grant_types" to listOf(DEVICE_CODE_GRANT))
            val device =
                client
                    .tokenRequest(url("/default/device_authorization"), basic(registration), mapOf("scope" to "api"))
                    .parse<Map<String, Any>>()
            client.get((device["verification_uri_complete"] as String).toHttpUrl()).close()

            client
                .tokenRequest(
                    tokenEndpointUrl("default"),
                    basic(registration),
                    mapOf("grant_type" to DEVICE_CODE_GRANT, "device_code" to device["device_code"] as String),
                ).code shouldBe 200
        }
    }

    @Test
    fun `a registered client without the device_code grant should not get a device code`() {
        withMockOAuth2Server(OAuth2Config(dynamicClientRegistration = true, deviceAuthorizationGrant = true)) {
            val registration = registered()

            val response = client.tokenRequest(url("/default/device_authorization"), basic(registration), mapOf("scope" to "api"))

            response.code shouldBe 400
            response.parse<Map<String, Any>>()["error"] shouldBe "unauthorized_client"
        }
    }

    @Test
    fun `the device_code grant should not be registrable unless enabled`() {
        withMockOAuth2Server(config) {
            register(mapOf("grant_types" to listOf(DEVICE_CODE_GRANT))).parse<Map<String, Any>>()["error"] shouldBe "invalid_client_metadata"
        }
    }

    @Test
    fun `a private_key_jwt assertion should only be accepted once and a malformed one should be invalid_client`() {
        val key = RSAKeyGenerator(2048).keyID("k1").generate()
        withMockOAuth2Server(config) {
            val registration =
                registered(
                    "token_endpoint_auth_method" to "private_key_jwt",
                    "grant_types" to listOf("client_credentials"),
                    "response_types" to emptyList<String>(),
                    "jwks" to mapOf("keys" to listOf(key.toPublicJWK().toJSONObject())),
                )
            val assertion = assertion(registration.id, JWSAlgorithm.RS256, RSASSASigner(key), jwtId = "once")

            fun request(parameters: Map<String, String>) =
                client.tokenRequest(tokenEndpointUrl("default"), mapOf("grant_type" to "client_credentials", "client_id" to registration.id) + parameters)

            request(assertion).code shouldBe 200
            request(assertion).code shouldBe 401
            request(assertion + ("client_assertion" to "nonsense")).parse<Map<String, Any>>()["error"] shouldBe "invalid_client"
        }
    }

    @Test
    fun `a client assertion should be judged on the clock of the token provider`() {
        val then = Instant.parse("2020-01-01T00:00:00Z")
        withMockOAuth2Server(OAuth2Config(dynamicClientRegistration = true, tokenProvider = OAuth2TokenProvider(systemTime = then))) {
            val registration =
                registered(
                    "token_endpoint_auth_method" to "client_secret_jwt",
                    "grant_types" to listOf("client_credentials"),
                    "response_types" to emptyList<String>(),
                )

            fun tokenWith(
                expiry: Instant,
                notBefore: Instant? = null,
            ) = client.tokenRequest(
                tokenEndpointUrl("default"),
                mapOf("grant_type" to "client_credentials", "client_id" to registration.id) +
                    assertion(registration.id, JWSAlgorithm.HS256, MACSigner(registration.secret), expiry = expiry, notBefore = notBefore),
            )

            tokenWith(then.plusSeconds(60)).code shouldBe 200
            tokenWith(then.minusSeconds(120)).code shouldBe 401
            tokenWith(then.plusSeconds(600), notBefore = then.plusSeconds(300)).code shouldBe 401
        }
    }

    @Test
    fun `a grant type that is not registered should be rejected`() {
        withMockOAuth2Server(config) {
            val registration = registered()

            val response =
                client.tokenRequest(tokenEndpointUrl("default"), basic(registration), mapOf("grant_type" to "client_credentials"))

            response.code shouldBe 400
            response.parse<Map<String, Any>>()["error"] shouldBe "unauthorized_client"
        }
    }

    @Test
    fun `an unregistered redirect_uri should be rejected without a redirect`() {
        withMockOAuth2Server(config) {
            val registration = registered()

            listOf("code", "token").forEach { responseType ->
                val response = authorize(registration, "https://evil.example.com/cb", responseType)

                response.code shouldBe 400
                response.headers["Location"] shouldBe null
            }
        }
    }

    @Test
    fun `clients that are not registered should still be accepted`() {
        withMockOAuth2Server(config) {
            val response = client.tokenRequest(tokenEndpointUrl("default"), "anyone" to "any", mapOf("grant_type" to "client_credentials"))

            response.code shouldBe 200
        }
    }

    @Test
    fun `a registration should only apply to its own issuer`() {
        withMockOAuth2Server(config) {
            val registration = registered()

            client
                .tokenRequest(tokenEndpointUrl("other"), registration.id to "wrong", mapOf("grant_type" to "client_credentials"))
                .code shouldBe 200
        }
    }

    @Test
    fun `a native client may use any port of its loopback redirect_uri`() {
        withMockOAuth2Server(config) {
            val registration =
                registered("application_type" to "native", "redirect_uris" to listOf("http://127.0.0.1/callback"))

            authorize(registration, "http://127.0.0.1:51004/callback").code shouldBe 302
            authorize(registration, "http://127.0.0.1:51004/other").code shouldBe 400
        }
    }

    @Test
    fun `revocation should require the credentials of a registered client`() {
        withMockOAuth2Server(config) {
            val registration = registered()
            val revoke = url("/default/revoke")

            client.tokenRequest(revoke, mapOf("client_id" to registration.id, "token" to "any")).code shouldBe 401
            client.tokenRequest(revoke, basic(registration), mapOf("token" to "any")).code shouldBe 200
        }
    }

    @Test
    fun `the configuration endpoint should read and update a registration`() {
        withMockOAuth2Server(config) {
            val registration = registered()

            manage("GET", registration).parse<Map<String, Any>>()["client_id"] shouldBe registration.id

            val update = mapOf("client_id" to registration.id, "redirect_uris" to listOf("https://new.example.com/cb"))
            manage("PUT", registration, update).parse<Map<String, Any>>().asClue {
                it["redirect_uris"] shouldBe listOf("https://new.example.com/cb")
                it["client_secret"] shouldBe registration.secret
                it["client_name"] shouldBe null
            }
            authorize(registration).code shouldBe 400
        }
    }

    @ParameterizedTest
    @CsvSource(
        "client_id, another",
        "client_secret, another",
        "client_id_issued_at, 1",
        "registration_access_token, another",
    )
    fun `an invalid update should be rejected`(
        name: String,
        value: String,
    ) {
        withMockOAuth2Server(config) {
            val registration = registered()
            val update = mapOf("client_id" to registration.id, "redirect_uris" to listOf(REDIRECT_URI), name to value)

            manage("PUT", registration, update).code shouldBe 400
        }
    }

    @Test
    fun `the configuration endpoint should require the registration access token of the client`() {
        withMockOAuth2Server(config) {
            val registration = registered()
            val other = registered()

            manage("GET", registration, token = null).asClue {
                it.code shouldBe 401
                it.headers["WWW-Authenticate"]!! shouldStartWith "Bearer"
            }
            manage("GET", registration, token = other.accessToken).code shouldBe 401
            manage("DELETE", registration, token = "wrong").code shouldBe 401
        }
    }

    @Test
    fun `a deleted client should not be accepted anymore`() {
        withMockOAuth2Server(config) {
            val registration = registered("grant_types" to listOf("authorization_code", "refresh_token"))
            val code = authorize(registration).authorizationCode!!
            val refreshToken = redeem(registration, code, basic(registration)).parse<Map<String, Any>>()["refresh_token"] as String

            manage("DELETE", registration).code shouldBe 204

            manage("GET", registration).code shouldBe 401
            authorize(registration).asClue {
                it.code shouldBe 401
                it.headers["Location"] shouldBe null
            }
            val refresh = mapOf("grant_type" to "refresh_token", "refresh_token" to refreshToken)
            client
                .tokenRequest(tokenEndpointUrl("default"), basic(registration), refresh)
                .body
                .string() shouldContain "invalid_client"
        }
    }

    private data class Registration(
        val id: String,
        val secret: String,
        val accessToken: String,
        val configurationUrl: HttpUrl,
    )

    private fun MockOAuth2Server.register(metadata: Map<String, Any>) = registerJson(jacksonObjectMapper().writeValueAsString(metadata))

    private fun MockOAuth2Server.registerJson(body: String): Response {
        val request =
            Request
                .Builder()
                .url(url("/default/register"))
                .post(body.toRequestBody("application/json".toMediaType()))
                .build()
        return client.newCall(request).execute()
    }

    private fun MockOAuth2Server.registered(vararg metadata: Pair<String, Any>): Registration {
        val body = register(mapOf("redirect_uris" to listOf(REDIRECT_URI), "client_name" to "app") + metadata).parse<Map<String, Any>>()
        return Registration(
            id = body["client_id"] as String,
            secret = body["client_secret"] as String? ?: "",
            accessToken = body["registration_access_token"] as String,
            configurationUrl = (body["registration_client_uri"] as String).toHttpUrl(),
        )
    }

    private fun manage(
        method: String,
        registration: Registration,
        body: Map<String, Any>? = null,
        token: String? = registration.accessToken,
    ): Response {
        val request =
            Request
                .Builder()
                .url(registration.configurationUrl)
                .method(method, body?.let { jacksonObjectMapper().writeValueAsString(it).toRequestBody("application/json".toMediaType()) })
                .apply { token?.let { header("Authorization", "Bearer $it") } }
                .build()
        return client.newCall(request).execute()
    }

    private fun MockOAuth2Server.authorize(
        registration: Registration,
        redirectUri: String = REDIRECT_URI,
        responseType: String = "code",
    ) = client.get(
        authorizationEndpointUrl("default"),
        parameters =
            mapOf(
                "client_id" to registration.id,
                "response_type" to responseType,
                "redirect_uri" to redirectUri,
                "scope" to "openid",
            ),
    )

    private fun basic(registration: Registration) = Headers.headersOf("Authorization", Credentials.basic(registration.id, registration.secret))

    private fun MockOAuth2Server.redeem(
        registration: Registration,
        code: String,
        headers: Headers = Headers.headersOf(),
        parameters: Map<String, String> = emptyMap(),
    ) = client.tokenRequest(
        tokenEndpointUrl("default"),
        headers,
        mapOf(
            "grant_type" to "authorization_code",
            "code" to code,
            "redirect_uri" to REDIRECT_URI,
        ) + (if (headers["Authorization"] == null) mapOf("client_id" to registration.id) else emptyMap()) + parameters,
    )

    private fun MockOAuth2Server.assertion(
        clientId: String,
        algorithm: JWSAlgorithm,
        signer: JWSSigner,
        jwtId: String? = null,
        expiry: Instant = Instant.now().plusSeconds(60),
        notBefore: Instant? = null,
    ): Map<String, String> {
        val claims =
            JWTClaimsSet
                .Builder()
                .issuer(clientId)
                .subject(clientId)
                .jwtID(jwtId)
                .audience(issuerUrl("default").toString())
                .expirationTime(Date.from(expiry))
                .notBeforeTime(notBefore?.let(Date::from))
                .build()
        val jwt = SignedJWT(JWSHeader.Builder(algorithm).build(), claims).apply { sign(signer) }
        return mapOf("client_assertion_type" to ClientAssertionType.JWT_BEARER, "client_assertion" to jwt.serialize())
    }
}
