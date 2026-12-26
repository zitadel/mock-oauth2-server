package no.nav.security.mock.oauth2.e2e

import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldMatch
import io.kotest.matchers.string.shouldNotContain
import no.nav.security.mock.oauth2.MockOAuth2Server
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.testutils.audience
import no.nav.security.mock.oauth2.testutils.claims
import no.nav.security.mock.oauth2.testutils.client
import no.nav.security.mock.oauth2.testutils.dpopKey
import no.nav.security.mock.oauth2.testutils.dpopProof
import no.nav.security.mock.oauth2.testutils.get
import no.nav.security.mock.oauth2.testutils.parse
import no.nav.security.mock.oauth2.testutils.post
import no.nav.security.mock.oauth2.testutils.subject
import no.nav.security.mock.oauth2.testutils.toTokenResponse
import no.nav.security.mock.oauth2.testutils.tokenRequest
import no.nav.security.mock.oauth2.token.DefaultOAuth2TokenCallback
import no.nav.security.mock.oauth2.token.OAuth2TokenProvider
import okhttp3.FormBody
import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import java.time.Instant

private const val DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"

class DeviceAuthorizationGrantIntegrationTest {
    private val client = client()
    private var now = Instant.now()
    private val servers = mutableListOf<MockOAuth2Server>()
    private val server = start()

    private fun start(
        config: OAuth2Config =
            OAuth2Config(
                deviceAuthorizationGrant = true,
                tokenProvider = OAuth2TokenProvider(timeProvider = { now }),
            ),
    ) = MockOAuth2Server(config).apply {
        start()
        servers.add(this)
    }

    @AfterEach
    fun shutdown() = servers.forEach { it.shutdown() }

    @Test
    fun `device authorization response should contain the codes and verification uris`() {
        val response = client.post(server.deviceAuthorizationEndpointUrl("default"), mapOf("client_id" to "tv"))

        response.code shouldBe 200
        response.header("Cache-Control") shouldBe "no-store"
        val body = response.parse<Map<String, Any>>()
        val userCode = body["user_code"] as String
        userCode shouldMatch "[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}"
        body["verification_uri"] shouldBe server.url("/default/device_verification").toString()
        body["verification_uri_complete"] shouldBe "${body["verification_uri"]}?user_code=$userCode"
        body["expires_in"] shouldBe 600
        body["interval"] shouldBe 5
        (body["device_code"] as String).length shouldBe 36
    }

    @Test
    fun `polling should be pending until the user approves, then return tokens once`() {
        val device = authorize("openid api")

        poll(device).error() shouldBe (400 to "authorization_pending")
        verify(device, "approve", "username" to "alice", "claims" to """{"acr":"high"}""").code shouldBe 200
        now = now.plusSeconds(5)
        val response = poll(device).toTokenResponse()

        response.status shouldBe 200
        response.scope shouldBe "openid api"
        response.accessToken.shouldNotBeNull().subject shouldBe "alice"
        response.idToken.shouldNotBeNull().subject shouldBe "alice"
        response.idToken.claims["acr"] shouldBe "high"
        response.idToken.audience shouldBe listOf("tv")
        poll(device).error() shouldBe (400 to "invalid_grant")

        val refreshed =
            client
                .tokenRequest(
                    server.tokenEndpointUrl("default"),
                    mapOf("grant_type" to "refresh_token", "refresh_token" to response.refreshToken!!, "client_id" to "tv"),
                ).toTokenResponse()
        refreshed.status shouldBe 200
        refreshed.accessToken.shouldNotBeNull().subject shouldBe "alice"
    }

    @Test
    fun `pending polls should not consume an enqueued token callback`() {
        val device = authorize("api")
        server.enqueueCallback(DefaultOAuth2TokenCallback(subject = "enqueued"))

        poll(device).error() shouldBe (400 to "authorization_pending")
        verify(device, "approve")
        val response = poll(device).toTokenResponse()

        response.accessToken.shouldNotBeNull().subject shouldBe "enqueued"
        response.idToken shouldBe null
    }

    @Test
    fun `polling faster than the interval should slow down and add five seconds each time`() {
        val device = authorize("api")

        poll(device).error() shouldBe (400 to "authorization_pending")
        now = now.plusSeconds(4)
        poll(device).error() shouldBe (400 to "slow_down")
        now = now.plusSeconds(9)
        poll(device).error() shouldBe (400 to "slow_down")
        now = now.plusSeconds(15)
        poll(device).error() shouldBe (400 to "authorization_pending")
    }

    @Test
    fun `an approved request should return tokens even when polled too fast`() {
        val device = authorize("api")
        poll(device)
        verify(device, "approve")

        poll(device).code shouldBe 200
    }

    @Test
    fun `a denied request should return access_denied`() {
        val device = authorize("api")

        verify(device, "deny").body.string() shouldContain "Device denied"

        poll(device).error() shouldBe (400 to "access_denied")
        verify(device, "approve").code shouldBe 400
        poll(device).error() shouldBe (400 to "access_denied")
    }

    @Test
    fun `an expired device code should return expired_token and can no longer be approved`() {
        val device = authorize("api")
        now = now.plusSeconds(600)

        verify(device, "approve").code shouldBe 400
        client.get(device.verificationUriComplete).code shouldBe 400
        poll(device).error() shouldBe (400 to "expired_token")
    }

    @Test
    fun `a device code should only be redeemable by its client at its issuer`() {
        val device = authorize("api")
        verify(device, "approve")

        poll(device, clientId = "other").error() shouldBe (400 to "invalid_grant")
        poll(device, issuerId = "other").error() shouldBe (400 to "invalid_grant")
        poll(device.copy(deviceCode = "unknown")).error() shouldBe (400 to "invalid_grant")
        poll(device).code shouldBe 200
    }

    @Test
    fun `the user code should be accepted in lower case and without the dash`() {
        val device = authorize("api")

        val response = verify(device.copy(userCode = " " + device.userCode.lowercase().replace("-", " ")), "approve")

        response.code shouldBe 200
        poll(device).code shouldBe 200
    }

    @Test
    fun `opening the complete verification uri should approve without interactive login`() {
        val device = authorize("api")

        client.get(device.verificationUriComplete).body.string() shouldContain "Device approved"

        poll(device).code shouldBe 200
    }

    @Test
    fun `with interactive login the page should ask the user before approving`() {
        val interactive = start(OAuth2Config(deviceAuthorizationGrant = true, interactiveLogin = true))
        val device = authorize("api", interactive)

        val page = client.get(device.verificationUriComplete).body.string()
        page shouldContain device.userCode
        page shouldContain "tv"
        page shouldContain "value=\"deny\""
        poll(device, server = interactive).error() shouldBe (400 to "authorization_pending")
        verify(device, "approve").code shouldBe 400
        verify(device, "approve", "username" to "bob").code shouldBe 200

        poll(device, server = interactive)
            .toTokenResponse()
            .accessToken
            .shouldNotBeNull()
            .subject shouldBe "bob"
    }

    @Test
    fun `the verification page without a code should show the entry form`() {
        val response = client.get(server.url("/default/device_verification"))

        response.code shouldBe 200
        response.body.string() shouldContain "name=\"user_code\""
    }

    @Test
    fun `with interactive login a typed code should lead to the confirmation page`() {
        val interactive = start(OAuth2Config(deviceAuthorizationGrant = true, interactiveLogin = true))
        val device = authorize("api", interactive)

        val entry = client.get(device.verificationUri).body.string()
        entry shouldContain "method=\"get\""
        entry shouldNotContain "value=\"approve\""

        client
            .get(device.verificationUri, parameters = mapOf("user_code" to device.userCode))
            .body
            .string() shouldContain "Client <strong>tv</strong>"
        poll(device, server = interactive).error() shouldBe (400 to "authorization_pending")
    }

    @Test
    fun `repeated parameters and claims without a username should be refused`() {
        val repeated =
            FormBody
                .Builder()
                .add("client_id", "tv")
                .add("scope", "a")
                .add("scope", "b")
                .build()
        val request =
            Request
                .Builder()
                .url(server.deviceAuthorizationEndpointUrl("default"))
                .post(repeated)
                .build()

        client.newCall(request).execute().error() shouldBe (400 to "invalid_request")

        val device = authorize("api")
        verify(device, "approve", "claims" to "{}").code shouldBe 400
        poll(device).error() shouldBe (400 to "authorization_pending")
    }

    @Test
    fun `invalid requests should be refused`() {
        val device = authorize("api")
        val endpoint = server.deviceAuthorizationEndpointUrl("default")
        val token = server.tokenEndpointUrl("default")

        client.post(endpoint, mapOf("scope" to "api")).error() shouldBe (401 to "invalid_client")
        client.tokenRequest(token, mapOf("grant_type" to DEVICE_CODE_GRANT, "client_id" to "tv")).error() shouldBe (400 to "invalid_request")
        verify(device, "maybe").code shouldBe 400
        client.post(device.verificationUri, mapOf("user_code" to device.userCode)).code shouldBe 400
        client.post(device.verificationUri, mapOf("action" to "approve")).code shouldBe 400
        verify(device.copy(userCode = "BBBB-BBBB"), "approve").code shouldBe 400
    }

    @Test
    fun `discovery should announce the grant only when enabled`() {
        val enabled = client.get(server.wellKnownUrl("default")).parse<Map<String, Any>>()
        enabled["device_authorization_endpoint"] shouldBe server.deviceAuthorizationEndpointUrl("default").toString()
        @Suppress("UNCHECKED_CAST")
        (enabled["grant_types_supported"] as List<String>) shouldContain DEVICE_CODE_GRANT

        val disabled = start(OAuth2Config())
        val body = client.get(disabled.wellKnownUrl("default")).body.string()
        body shouldNotContain "device_authorization_endpoint"
        body shouldNotContain "grant_types_supported"
    }

    @Test
    fun `the grant and its endpoints should not exist unless enabled`() {
        val disabled = start(OAuth2Config())

        client.post(disabled.deviceAuthorizationEndpointUrl("default"), mapOf("client_id" to "tv")).code shouldBe 404
        client.get(disabled.url("/default/device_verification")).code shouldBe 404
        client
            .tokenRequest(
                disabled.tokenEndpointUrl("default"),
                mapOf("grant_type" to DEVICE_CODE_GRANT, "client_id" to "tv", "device_code" to "x"),
            ).error() shouldBe (400 to "unsupported_grant_type")
    }

    @Test
    fun `resources sent to device authorization should restrict the access token audience`() {
        val resources = listOf("https://a.example/api", "https://b.example/api")
        val device = authorizeForResources(*resources.toTypedArray())
        verify(device, "approve")

        val response = poll(device).toTokenResponse()

        response.accessToken.shouldNotBeNull().audience shouldBe resources
        val refresh = mapOf("grant_type" to "refresh_token", "refresh_token" to response.refreshToken!!, "client_id" to "tv")
        client.tokenRequest(server.tokenEndpointUrl("default"), refresh + ("resource" to "https://c.example/api")).error() shouldBe (400 to "invalid_target")
    }

    @Test
    fun `a resource that was not authorized or is not absolute should be refused`() {
        val device = authorizeForResources("https://a.example/api")
        verify(device, "approve")

        client
            .tokenRequest(
                server.tokenEndpointUrl("default"),
                mapOf(
                    "grant_type" to DEVICE_CODE_GRANT,
                    "device_code" to device.deviceCode,
                    "client_id" to "tv",
                    "resource" to "https://c.example/api",
                ),
            ).error() shouldBe (400 to "invalid_target")
        client
            .post(server.deviceAuthorizationEndpointUrl("default"), mapOf("client_id" to "tv", "resource" to "relative"))
            .error() shouldBe (400 to "invalid_target")
    }

    @Test
    fun `a registered client should have to authenticate at the device authorization endpoint`() {
        val registering = start(OAuth2Config(deviceAuthorizationGrant = true, dynamicClientRegistration = true))
        val id =
            client
                .newCall(
                    Request
                        .Builder()
                        .url(registering.url("/default/register"))
                        .post("""{"redirect_uris":["http://mycallback"]}""".toRequestBody("application/json".toMediaType()))
                        .build(),
                ).execute()
                .parse<Map<String, Any>>()["client_id"]
                .toString()

        client.post(registering.deviceAuthorizationEndpointUrl("default"), mapOf("client_id" to id)).error() shouldBe (401 to "invalid_client")
    }

    @Test
    fun `a refresh token from a device code redeemed with a DPoP proof should be bound to its key`() {
        val dpop = start(OAuth2Config(deviceAuthorizationGrant = true, dpop = true))
        val url = dpop.tokenEndpointUrl("default")
        val device = authorize("api", dpop)
        verify(device, "approve")

        val response =
            client
                .tokenRequest(
                    url,
                    Headers.headersOf("DPoP", dpopProof(dpopKey(), url)),
                    mapOf("grant_type" to DEVICE_CODE_GRANT, "device_code" to device.deviceCode, "client_id" to "tv"),
                ).toTokenResponse()

        client
            .tokenRequest(url, mapOf("grant_type" to "refresh_token", "refresh_token" to response.refreshToken!!, "client_id" to "tv"))
            .error() shouldBe (400 to "invalid_grant")
    }

    private fun authorizeForResources(vararg resources: String): Device {
        val form =
            FormBody
                .Builder()
                .add("client_id", "tv")
                .apply { resources.forEach { add("resource", it) } }
                .build()
        val request =
            Request
                .Builder()
                .url(server.deviceAuthorizationEndpointUrl("default"))
                .post(form)
                .build()
        return client.newCall(request).execute().device()
    }

    private fun Response.device(): Device {
        val body = parse<Map<String, Any>>()
        return Device(
            body["device_code"] as String,
            body["user_code"] as String,
            (body["verification_uri"] as String).toHttpUrl(),
            (body["verification_uri_complete"] as String).toHttpUrl(),
        )
    }

    private data class Device(
        val deviceCode: String,
        val userCode: String,
        val verificationUri: HttpUrl,
        val verificationUriComplete: HttpUrl,
    )

    private fun authorize(
        scope: String,
        server: MockOAuth2Server = this.server,
    ): Device = client.post(server.deviceAuthorizationEndpointUrl("default"), mapOf("client_id" to "tv", "scope" to scope)).device()

    private fun poll(
        device: Device,
        clientId: String = "tv",
        issuerId: String = "default",
        server: MockOAuth2Server = this.server,
    ) = client.tokenRequest(
        server.tokenEndpointUrl(issuerId),
        mapOf("grant_type" to DEVICE_CODE_GRANT, "device_code" to device.deviceCode, "client_id" to clientId),
    )

    private fun verify(
        device: Device,
        action: String,
        vararg parameters: Pair<String, String>,
    ) = client.post(device.verificationUri, mapOf("user_code" to device.userCode, "action" to action) + parameters)

    private fun Response.error(): Pair<Int, Any?> = code to parse<Map<String, Any>>()["error"]
}
