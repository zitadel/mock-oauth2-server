package no.nav.security.mock.oauth2.device

import com.fasterxml.jackson.annotation.JsonProperty
import com.nimbusds.oauth2.sdk.Scope
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.DEVICE_AUTHORIZATION
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.DEVICE_VERIFICATION
import no.nav.security.mock.oauth2.extensions.issuerId
import no.nav.security.mock.oauth2.extensions.toDeviceVerificationUrl
import no.nav.security.mock.oauth2.extensions.urlDecode
import no.nav.security.mock.oauth2.grant.DeviceAuthorization
import no.nav.security.mock.oauth2.grant.DeviceAuthorizationManager
import no.nav.security.mock.oauth2.grant.DeviceDecision
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import no.nav.security.mock.oauth2.http.OAuth2HttpResponse
import no.nav.security.mock.oauth2.http.Route
import no.nav.security.mock.oauth2.http.html
import no.nav.security.mock.oauth2.http.json
import no.nav.security.mock.oauth2.http.templateMapper
import no.nav.security.mock.oauth2.http.withNoStore
import no.nav.security.mock.oauth2.invalidRequest
import no.nav.security.mock.oauth2.invalidTarget
import no.nav.security.mock.oauth2.login.Login
import no.nav.security.mock.oauth2.missingParameter
import java.net.URI

private val log = KotlinLogging.logger { }

internal data class DeviceAuthorizationResponse(
    @get:JsonProperty("device_code")
    val deviceCode: String,
    @get:JsonProperty("user_code")
    val userCode: String,
    @get:JsonProperty("verification_uri")
    val verificationUri: String,
    @get:JsonProperty("verification_uri_complete")
    val verificationUriComplete: String,
    @get:JsonProperty("expires_in")
    val expiresIn: Long,
    @get:JsonProperty("interval")
    val interval: Long,
)

/** The device authorization endpoint and the verification page of RFC 8628. */
internal fun Route.Builder.deviceAuthorization(
    config: OAuth2Config,
    manager: DeviceAuthorizationManager,
    identifyClient: (OAuth2HttpRequest) -> String,
) = apply {
    post(DEVICE_AUTHORIZATION) { request ->
        log.debug { "handle device authorization request $request" }
        request.requireNoRepeatedParameters()
        val clientId = identifyClient(request)
        val scope = request.formParameters.get("scope")?.let(Scope::parse) ?: Scope()
        val authorization = manager.authorize(request.url.issuerId(), clientId, scope, request.resources())
        val verificationUri = request.url.toDeviceVerificationUrl()
        json(
            DeviceAuthorizationResponse(
                deviceCode = authorization.deviceCode,
                userCode = authorization.userCode,
                verificationUri = verificationUri.toString(),
                verificationUriComplete =
                    verificationUri
                        .newBuilder()
                        .addQueryParameter("user_code", authorization.userCode)
                        .build()
                        .toString(),
                expiresIn = config.deviceCodeExpiry,
                interval = config.devicePollingInterval,
            ),
        ).withNoStore()
    }
    get(DEVICE_VERIFICATION) { request ->
        val userCode = request.url.queryParameter("user_code")
        when {
            userCode.isNullOrBlank() -> {
                verificationPage(config)
            }

            else -> {
                val issuerId = request.url.issuerId()
                val authorization = manager.awaitingDecision(issuerId, userCode)
                when {
                    authorization == null -> {
                        invalidUserCode(config)
                    }

                    config.interactiveLogin -> {
                        verificationPage(config, authorization)
                    }

                    else -> {
                        manager.decideAndRender(config, issuerId, userCode, DeviceDecision.Approved(null))
                    }
                }
            }
        }
    }
    post(DEVICE_VERIFICATION) { request ->
        val userCode = request.formParameters.get("user_code") ?: missingParameter("user_code")
        val decision =
            when (request.formParameters.get("action") ?: missingParameter("action")) {
                "approve" -> DeviceDecision.Approved(request.login(config.interactiveLogin))
                "deny" -> DeviceDecision.Denied
                else -> invalidRequest("action must be approve or deny")
            }
        manager.decideAndRender(config, request.url.issuerId(), userCode, decision)
    }
}

private fun DeviceAuthorizationManager.decideAndRender(
    config: OAuth2Config,
    issuerId: String,
    userCode: String,
    decision: DeviceDecision,
): OAuth2HttpResponse =
    if (decide(issuerId, userCode, decision)) {
        val outcome = if (decision is DeviceDecision.Approved) "approved" else "denied"
        html(templateMapper.deviceVerificationHtml(config.interactiveLogin, message = "Device $outcome. You can return to your device."))
    } else {
        invalidUserCode(config)
    }

private fun verificationPage(
    config: OAuth2Config,
    authorization: DeviceAuthorization? = null,
): OAuth2HttpResponse =
    html(
        templateMapper.deviceVerificationHtml(
            config.interactiveLogin,
            userCode = authorization?.userCode,
            clientId = authorization?.clientId,
            scope = authorization?.scope?.toString(),
        ),
    ).withNoStore()

private fun invalidUserCode(config: OAuth2Config): OAuth2HttpResponse =
    html(
        templateMapper.deviceVerificationHtml(config.interactiveLogin, message = "The code is unknown, expired or already used."),
    ).copy(status = 400)

private fun OAuth2HttpRequest.login(required: Boolean): Login? {
    val username = formParameters.get("username")?.ifBlank { null }
    val claims = formParameters.get("claims")?.ifBlank { null }
    if (username == null) {
        if (required) missingParameter("username")
        if (claims != null) invalidRequest("claims requires a username")
        return null
    }
    return Login(username, claims)
}

// RFC 8707 section 2: each resource is an absolute URI without a fragment
private fun OAuth2HttpRequest.resources(): List<URI> =
    asNimbusHTTPRequest().bodyAsFormParameters["resource"].orEmpty().map { value ->
        runCatching { URI(value) }.getOrNull()?.takeIf { it.isAbsolute && it.fragment == null }
            ?: invalidTarget("resource must be an absolute URI without a fragment")
    }

// RFC 8628 section 3.1: request parameters must not be included more than once, except resource (RFC 8707)
private fun OAuth2HttpRequest.requireNoRepeatedParameters() {
    val names =
        body
            .orEmpty()
            .split("&")
            .filter { it.contains("=") }
            .map { it.substringBefore("=").urlDecode() }
    val single = names.filter { it != "resource" }
    if (single.size != single.toSet().size) invalidRequest("request parameters must not be included more than once")
}
