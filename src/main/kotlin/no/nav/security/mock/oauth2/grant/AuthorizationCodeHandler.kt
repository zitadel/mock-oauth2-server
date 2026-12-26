package no.nav.security.mock.oauth2.grant

import com.nimbusds.jwt.SignedJWT
import com.nimbusds.oauth2.sdk.AuthorizationCode
import com.nimbusds.oauth2.sdk.AuthorizationCodeGrant
import com.nimbusds.oauth2.sdk.AuthorizationRequest
import com.nimbusds.oauth2.sdk.OAuth2Error
import com.nimbusds.oauth2.sdk.Scope
import com.nimbusds.oauth2.sdk.TokenRequest
import com.nimbusds.oauth2.sdk.id.Issuer
import com.nimbusds.openid.connect.sdk.AuthenticationRequest
import com.nimbusds.openid.connect.sdk.AuthenticationSuccessResponse
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.dpop.DPoP
import no.nav.security.mock.oauth2.extensions.authorizationCode
import no.nav.security.mock.oauth2.extensions.clientIdAsString
import no.nav.security.mock.oauth2.extensions.expiresIn
import no.nav.security.mock.oauth2.extensions.issuerId
import no.nav.security.mock.oauth2.extensions.verifyPkce
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import no.nav.security.mock.oauth2.http.OAuth2TokenResponse
import no.nav.security.mock.oauth2.login.Login
import no.nav.security.mock.oauth2.token.OAuth2TokenCallback
import no.nav.security.mock.oauth2.token.OAuth2TokenProvider
import no.nav.security.mock.oauth2.unsupportedResponseType
import okhttp3.HttpUrl
import java.time.Duration
import java.time.Instant
import java.util.UUID
import kotlin.collections.set

private val log = KotlinLogging.logger {}

internal data class IssuedAuthorizationCode(
    val authorizationRequest: AuthorizationRequest,
    val issuerId: String,
    val issuedAt: Instant,
    val login: Login?,
)

internal class AuthorizationCodeHandler(
    private val tokenProvider: OAuth2TokenProvider,
    private val refreshTokenManager: RefreshTokenManager,
    private val enqueuedCallbackSupplier: ((issuerId: String) -> OAuth2TokenCallback?)? = null,
    private val codesOldestFirst: LinkedHashMap<AuthorizationCode, IssuedAuthorizationCode> = LinkedHashMap(),
    private val codeLimit: Int? = OAuth2Config.DEFAULT_AUTHORIZATION_CODE_LIMIT,
    private val dpop: DPoP? = null,
) : GrantHandler {
    private var lastPurge: Instant = Instant.MIN

    fun authorizationCodeResponse(
        issuerId: String,
        authorizationRequest: AuthorizationRequest,
        login: Login? = null,
        issuer: Issuer? = null,
    ): AuthenticationSuccessResponse {
        when {
            authorizationRequest.responseType.impliesCodeFlow() -> {
                val code = AuthorizationCode()
                log.debug { "issuing authorization code $code" }
                val issuedAt = tokenProvider.now()
                login?.also { log.debug { "adding user with username ${it.username} to cache" } }
                synchronized(codesOldestFirst) {
                    purgeExpiredOncePerInterval(issuedAt)
                    codesOldestFirst[code] = IssuedAuthorizationCode(authorizationRequest, issuerId, issuedAt, login)
                    evictOldestBeyondLimit()
                }
                return AuthenticationSuccessResponse(
                    authorizationRequest.redirectionURI,
                    code,
                    null,
                    null,
                    authorizationRequest.state,
                    null,
                    issuer,
                    authorizationRequest.responseMode,
                )
            }

            else -> {
                unsupportedResponseType("only response_type=code is supported")
            }
        }
    }

    override fun tokenResponse(
        request: OAuth2HttpRequest,
        issuerUrl: HttpUrl,
        oAuth2TokenCallback: OAuth2TokenCallback,
    ): OAuth2TokenResponse {
        val tokenRequest = request.asNimbusTokenRequest()
        val code = tokenRequest.authorizationCode()
        val issuerId = request.url.issuerId()
        log.debug { "issuing token for code=$code" }

        val issued =
            takeCodeSoItCanOnlyBeUsedOnce(code)
                ?: revokeRefreshTokensAndRejectUnknownOrReused(code, issuerId)
        if (issued.isExpired(tokenProvider.now())) {
            invalidGrant("authorization code has expired")
        }
        val authorizationRequest = issued.authorizationRequest
        val oidcRequest = authorizationRequest as? AuthenticationRequest
        val authTime = issued.issuedAt.takeIf { oidcRequest != null && oidcRequest.maxAge >= 0 }

        if (issued.issuerId != issuerId) {
            throw OAuth2Exception(
                OAuth2Error.INVALID_GRANT.setDescription("authorization code was issued by a different issuer"),
                "authorization code issuer mismatch",
            )
        }

        verifyClientAndRedirectUri(authorizationRequest, tokenRequest)
        authorizationRequest.verifyPkce(tokenRequest)
        val proofKey = dpop?.proofKey(request)
        if (dpop != null) authorizationRequest.verifyDpopKey(proofKey)
        val authorizedResources = authorizationRequest.resources.orEmpty()
        tokenRequest.requireResourcesWithin(authorizedResources)
        // a code requested without resource is granted the resources the client names when redeeming it
        val grantedResources = authorizedResources.ifEmpty { tokenRequest.resourcesOrEmpty() }
        val resourceTokenRequest = request.asTokenRequestForResources(grantedResources)

        val scope = tokenRequest.scope?.toString()
        val nonce = oidcRequest?.nonce?.value
        val tokenCallback = enqueuedCallbackSupplier?.invoke(issuerId) ?: oAuth2TokenCallback
        val loginTokenCallbackOrDefault = issued.login?.let { LoginOAuth2TokenCallback(it, tokenCallback) } ?: tokenCallback
        val idTokenSubject =
            oidcRequest?.let { loginTokenCallbackOrDefault.subject(resourceTokenRequest) ?: UUID.randomUUID().toString() }
        val idToken =
            idTokenSubject?.let { tokenProvider.idToken(resourceTokenRequest, issuerUrl, loginTokenCallbackOrDefault, nonce, it, authTime) }
        val accessToken: SignedJWT = tokenProvider.accessToken(resourceTokenRequest, issuerUrl, loginTokenCallbackOrDefault, nonce)
        val refreshToken: RefreshToken =
            refreshTokenManager.refreshToken(
                RefreshTokenState(
                    loginTokenCallbackOrDefault,
                    tokenRequest.clientIdAsString(),
                    idTokenSubject,
                    authTime,
                    authorizationRequest.scope ?: Scope(),
                    issuedFromCode = code,
                    openIdRequested = oidcRequest != null,
                    // only public clients get key-bound refresh tokens, RFC 9449 section 5
                    dpopKey = proofKey?.takeIf { tokenRequest.clientAuthentication == null },
                    grantedResources = grantedResources,
                ),
                nonce,
            )

        return OAuth2TokenResponse(
            tokenType = "Bearer",
            idToken = idToken?.serialize(),
            accessToken = accessToken.serialize(),
            refreshToken = refreshToken,
            expiresIn = accessToken.expiresIn(tokenProvider.now()),
            scope = scope,
        )
    }

    private fun revokeRefreshTokensAndRejectUnknownOrReused(
        code: AuthorizationCode,
        issuerId: String,
    ): Nothing {
        refreshTokenManager.revokeIssuedFrom(code, issuerId)
        invalidGrant("unknown or already-used authorization code")
    }

    private fun verifyClientAndRedirectUri(
        authorizationRequest: AuthorizationRequest,
        tokenRequest: TokenRequest,
    ) {
        val tokenClientId = tokenRequest.clientAuthentication?.clientID ?: tokenRequest.clientID
        if (tokenClientId != authorizationRequest.clientID) {
            invalidGrant("authorization code was issued to a different client")
        }
        val originalRedirectUri = authorizationRequest.redirectionURI
        if (originalRedirectUri != null) {
            val grant = tokenRequest.authorizationGrant as AuthorizationCodeGrant
            if (grant.redirectionURI?.toString() != originalRedirectUri.toString()) {
                invalidGrant("redirect_uri does not match the authorization request")
            }
        }
    }

    private fun AuthorizationRequest.verifyDpopKey(proofKey: String?) {
        val expected = dPoPJWKThumbprintConfirmation?.value?.toString() ?: return
        if (expected != proofKey) {
            invalidGrant("authorization code is bound to a DPoP key that was not proven")
        }
    }

    private fun invalidGrant(message: String): Nothing = throw OAuth2Exception(OAuth2Error.INVALID_GRANT.setDescription(message), message)

    private fun IssuedAuthorizationCode.isExpired(at: Instant): Boolean = Duration.between(issuedAt, at) >= RFC_6749_RECOMMENDED_MAX_CODE_LIFETIME

    private fun takeCodeSoItCanOnlyBeUsedOnce(code: AuthorizationCode): IssuedAuthorizationCode? =
        synchronized(codesOldestFirst) { codesOldestFirst.remove(code) }

    private fun purgeExpiredOncePerInterval(at: Instant) {
        if (Duration.between(lastPurge, at) < PURGE_INTERVAL) {
            return
        }
        lastPurge = at
        codesOldestFirst.values.removeIf { it.isExpired(at) }
    }

    private fun evictOldestBeyondLimit() {
        val codeLimit = codeLimit ?: return
        val keys = codesOldestFirst.keys.iterator()
        while (codesOldestFirst.size > codeLimit && keys.hasNext()) {
            keys.next()
            keys.remove()
        }
    }

    internal companion object {
        val RFC_6749_RECOMMENDED_MAX_CODE_LIFETIME: Duration = Duration.ofMinutes(10)
        private val PURGE_INTERVAL: Duration = Duration.ofMinutes(1)
    }
}
