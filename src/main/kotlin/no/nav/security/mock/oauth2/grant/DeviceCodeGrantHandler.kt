package no.nav.security.mock.oauth2.grant

import com.nimbusds.oauth2.sdk.TokenRequest
import com.nimbusds.oauth2.sdk.device.DeviceCodeGrant
import com.nimbusds.openid.connect.sdk.OIDCScopeValue
import no.nav.security.mock.oauth2.dpop.DPoP
import no.nav.security.mock.oauth2.extensions.clientIdAsString
import no.nav.security.mock.oauth2.extensions.expiresIn
import no.nav.security.mock.oauth2.extensions.issuerId
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import no.nav.security.mock.oauth2.http.OAuth2TokenResponse
import no.nav.security.mock.oauth2.invalidRequest
import no.nav.security.mock.oauth2.token.OAuth2TokenCallback
import no.nav.security.mock.oauth2.token.OAuth2TokenProvider
import okhttp3.HttpUrl
import java.util.UUID

internal class DeviceCodeGrantHandler(
    private val tokenProvider: OAuth2TokenProvider,
    private val refreshTokenManager: RefreshTokenManager,
    private val deviceAuthorizationManager: DeviceAuthorizationManager,
    private val enqueuedCallbackSupplier: (issuerId: String) -> OAuth2TokenCallback?,
    private val dpop: DPoP? = null,
) : GrantHandler {
    override fun tokenResponse(
        request: OAuth2HttpRequest,
        issuerUrl: HttpUrl,
        oAuth2TokenCallback: OAuth2TokenCallback,
    ): OAuth2TokenResponse {
        val tokenRequest = request.asNimbusTokenRequest()
        val issuerId = request.url.issuerId()
        val (authorization, approval) =
            deviceAuthorizationManager.poll(tokenRequest.deviceCode(), issuerId, tokenRequest.clientIdAsString())
        tokenRequest.requireResourcesWithin(authorization.resources)
        // like a code, a device code requested without resource is granted what the client names when redeeming it
        val grantedResources = authorization.resources.ifEmpty { tokenRequest.resourcesOrEmpty() }
        val resourceTokenRequest = request.asTokenRequestForResources(grantedResources)
        val callback = enqueuedCallbackSupplier(issuerId) ?: oAuth2TokenCallback
        val tokenCallback = approval.login?.let { LoginOAuth2TokenCallback(it, callback) } ?: callback
        val openIdRequested = authorization.scope.contains(OIDCScopeValue.OPENID)
        val idTokenSubject =
            if (openIdRequested) tokenCallback.subject(resourceTokenRequest) ?: UUID.randomUUID().toString() else null
        val idToken = idTokenSubject?.let { tokenProvider.idToken(resourceTokenRequest, issuerUrl, tokenCallback, null, it, null) }
        val accessToken = tokenProvider.accessToken(resourceTokenRequest, issuerUrl, tokenCallback)
        val refreshToken =
            refreshTokenManager.refreshToken(
                RefreshTokenState(
                    tokenCallback,
                    authorization.clientId,
                    idTokenSubject,
                    grantedScope = authorization.scope,
                    openIdRequested = openIdRequested,
                    grantedResources = grantedResources,
                    // only public clients get key-bound refresh tokens, RFC 9449 section 5
                    dpopKey = dpop?.proofKey(request)?.takeIf { tokenRequest.clientAuthentication == null },
                ),
            )

        return OAuth2TokenResponse(
            tokenType = "Bearer",
            idToken = idToken?.serialize(),
            accessToken = accessToken.serialize(),
            refreshToken = refreshToken,
            expiresIn = accessToken.expiresIn(tokenProvider.now()),
            scope = authorization.scope.takeUnless { it.isEmpty() }?.toString(),
        )
    }

    private fun TokenRequest.deviceCode(): String =
        (authorizationGrant as? DeviceCodeGrant)?.deviceCode?.value ?: invalidRequest("missing required parameter device_code")
}
