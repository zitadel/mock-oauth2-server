package no.nav.security.mock.oauth2.http

import com.nimbusds.oauth2.sdk.AuthorizationRequest
import com.nimbusds.oauth2.sdk.ErrorObject
import com.nimbusds.oauth2.sdk.GeneralException
import com.nimbusds.oauth2.sdk.GrantType
import com.nimbusds.oauth2.sdk.GrantType.AUTHORIZATION_CODE
import com.nimbusds.oauth2.sdk.GrantType.CLIENT_CREDENTIALS
import com.nimbusds.oauth2.sdk.GrantType.DEVICE_CODE
import com.nimbusds.oauth2.sdk.GrantType.JWT_BEARER
import com.nimbusds.oauth2.sdk.GrantType.PASSWORD
import com.nimbusds.oauth2.sdk.GrantType.REFRESH_TOKEN
import com.nimbusds.oauth2.sdk.GrantType.TOKEN_EXCHANGE
import com.nimbusds.oauth2.sdk.OAuth2Error
import com.nimbusds.oauth2.sdk.ParseException
import com.nimbusds.oauth2.sdk.ResponseMode
import com.nimbusds.oauth2.sdk.Scope
import com.nimbusds.oauth2.sdk.auth.ClientAuthentication
import com.nimbusds.oauth2.sdk.auth.ClientSecretBasic
import com.nimbusds.oauth2.sdk.id.Issuer
import com.nimbusds.oauth2.sdk.token.BearerTokenError
import com.nimbusds.openid.connect.sdk.AuthenticationErrorResponse
import com.nimbusds.openid.connect.sdk.OIDCError
import com.nimbusds.openid.connect.sdk.OIDCScopeValue
import io.github.oshai.kotlinlogging.KotlinLogging
import io.netty.handler.codec.http.HttpHeaderNames
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.authzen.AuthZenRequestIdInterceptor
import no.nav.security.mock.oauth2.authzen.authZen
import no.nav.security.mock.oauth2.client.AuthMethod
import no.nav.security.mock.oauth2.client.CLIENT_ASSERTION_ALGORITHMS
import no.nav.security.mock.oauth2.client.ClientAuthenticator
import no.nav.security.mock.oauth2.client.ClientRegistrationEndpoint
import no.nav.security.mock.oauth2.client.ClientRegistry
import no.nav.security.mock.oauth2.client.SECRET_ASSERTION_ALGORITHMS
import no.nav.security.mock.oauth2.client.toRegistrationEndpointUrl
import no.nav.security.mock.oauth2.clientauth.ClientAssertionValidator
import no.nav.security.mock.oauth2.debugger.DebuggerRequestHandler
import no.nav.security.mock.oauth2.device.deviceAuthorization
import no.nav.security.mock.oauth2.dpop.DPOP
import no.nav.security.mock.oauth2.dpop.DPoP
import no.nav.security.mock.oauth2.dpop.DPoPException
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.AUTHORIZATION
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.END_SESSION
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.JWKS
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.OAUTH2_WELL_KNOWN
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.OIDC_WELL_KNOWN
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.PUSHED_AUTHORIZATION_REQUEST
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.REVOKE
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.TOKEN
import no.nav.security.mock.oauth2.extensions.SUPPORTED_RESPONSE_MODES
import no.nav.security.mock.oauth2.extensions.isAuthorizationEndpointUrl
import no.nav.security.mock.oauth2.extensions.isLoginPrompt
import no.nav.security.mock.oauth2.extensions.isPromptNone
import no.nav.security.mock.oauth2.extensions.issuerId
import no.nav.security.mock.oauth2.extensions.requestingClientId
import no.nav.security.mock.oauth2.extensions.requireAbsoluteRedirectUri
import no.nav.security.mock.oauth2.extensions.requireSupportedCodeChallengeMethod
import no.nav.security.mock.oauth2.extensions.requireSupportedResponseMode
import no.nav.security.mock.oauth2.extensions.requireSupportedResponseType
import no.nav.security.mock.oauth2.extensions.toAuthorizationEndpointUrl
import no.nav.security.mock.oauth2.extensions.toDeviceAuthorizationEndpointUrl
import no.nav.security.mock.oauth2.extensions.toIssuerUrl
import no.nav.security.mock.oauth2.extensions.toPushedAuthorizationRequestUrl
import no.nav.security.mock.oauth2.extensions.urlDecode
import no.nav.security.mock.oauth2.grant.AuthorizationCodeHandler
import no.nav.security.mock.oauth2.grant.ClientCredentialsGrantHandler
import no.nav.security.mock.oauth2.grant.DeviceAuthorizationManager
import no.nav.security.mock.oauth2.grant.DeviceCodeGrantHandler
import no.nav.security.mock.oauth2.grant.GrantHandler
import no.nav.security.mock.oauth2.grant.ID_JAG_GRANT_PROFILE
import no.nav.security.mock.oauth2.grant.ID_JAG_TOKEN_TYPE
import no.nav.security.mock.oauth2.grant.IdentityAssertionGrant
import no.nav.security.mock.oauth2.grant.JwtBearerGrantHandler
import no.nav.security.mock.oauth2.grant.PasswordGrantHandler
import no.nav.security.mock.oauth2.grant.RefreshToken
import no.nav.security.mock.oauth2.grant.RefreshTokenGrantHandler
import no.nav.security.mock.oauth2.grant.RefreshTokenManager
import no.nav.security.mock.oauth2.grant.TokenExchangeGrantHandler
import no.nav.security.mock.oauth2.introspect.introspect
import no.nav.security.mock.oauth2.invalidClient
import no.nav.security.mock.oauth2.invalidRequest
import no.nav.security.mock.oauth2.invalidRequestUri
import no.nav.security.mock.oauth2.login.Login
import no.nav.security.mock.oauth2.login.LoginRequestHandler
import no.nav.security.mock.oauth2.missingParameter
import no.nav.security.mock.oauth2.par.PushedAuthorizationRequestStore
import no.nav.security.mock.oauth2.requestNotSupported
import no.nav.security.mock.oauth2.requestUriNotSupported
import no.nav.security.mock.oauth2.requestobject.RequestObjectVerifier
import no.nav.security.mock.oauth2.token.DefaultOAuth2TokenCallback
import no.nav.security.mock.oauth2.token.OAuth2TokenCallback
import no.nav.security.mock.oauth2.unsupportedGrantType
import no.nav.security.mock.oauth2.userinfo.userInfo
import okhttp3.Headers
import okhttp3.HttpUrl
import java.net.URI
import java.net.URLEncoder
import java.nio.file.Paths
import java.time.Duration
import java.util.concurrent.BlockingQueue
import java.util.concurrent.LinkedBlockingQueue

private val log = KotlinLogging.logger {}

private val grantsThatTakeEnqueuedCallbackAfterValidation = setOf(AUTHORIZATION_CODE, REFRESH_TOKEN, DEVICE_CODE)

private val SHA256_THUMBPRINT = Regex("[A-Za-z0-9_-]{43}")
private val clientAuthenticationParameters = listOf("client_secret", "client_assertion", "client_assertion_type")

private fun URI.isHttp() = scheme?.lowercase() in setOf("http", "https")

private fun AuthorizationRequest.requireHttpFormPostCallback() {
    if (responseMode == ResponseMode.FORM_POST && !redirectionURI.isHttp()) {
        invalidRequest("form_post redirect_uri must be an HTTP(S) URL")
    }
}

private fun OAuth2HttpRequest.requireNoRequestObject() {
    val requestUrl = authorizationRequestUrl()
    if (!requestUrl.queryParameter("request").isNullOrBlank()) requestNotSupported()
    if (!requestUrl.queryParameter("request_uri").isNullOrBlank()) requestUriNotSupported()
}

private fun OAuth2HttpRequest.asAuthorizationRequest(): AuthorizationRequest =
    authorizationRequestUrl().let { requestUrl ->
        if (Scope.parse(requestUrl.queryParameter("scope"))?.contains(OIDCScopeValue.OPENID) == true) {
            asAuthenticationRequest()
        } else {
            AuthorizationRequest.parse(requestUrl.toUri())
        }
    }

private fun OAuth2HttpRequest.asValidAuthorizationRequest(): AuthorizationRequest {
    requireNoRequestObject()
    return asAuthorizationRequest().apply {
        requireAbsoluteRedirectUri()
        requireSupportedResponseMode()
        requireHttpFormPostCallback()
        requireSupportedResponseType()
        requireSupportedCodeChallengeMethod()
    }
}

private fun AuthorizationRequest.requireWellFormedDpopKey() {
    val thumbprint = dPoPJWKThumbprintConfirmation?.value?.toString() ?: return
    if (!thumbprint.matches(SHA256_THUMBPRINT)) {
        invalidRequest("dpop_jkt must be a base64url encoded SHA-256 JWK thumbprint")
    }
}

private fun AuthorizationRequest.loginRequired(issuer: Issuer?) =
    AuthenticationErrorResponse(redirectionURI, OIDCError.LOGIN_REQUIRED, state, issuer, impliedResponseMode())

class OAuth2HttpRequestHandler(
    private val config: OAuth2Config,
) {
    private val loginRequestHandler = LoginRequestHandler(templateMapper, config)
    private val debuggerRequestHandler = DebuggerRequestHandler(config.httpServer)
    private val tokenCallbackQueue: BlockingQueue<OAuth2TokenCallback> = LinkedBlockingQueue()
    private val clientAssertionValidator = config.clientAssertionKeys?.let { ClientAssertionValidator(it, config.tokenProvider::now) }
    private val refreshTokenManager =
        RefreshTokenManager(
            expiryAfterLastUse = config.refreshTokenExpiry.takeIf { it != 0L }?.let(Duration::ofSeconds),
            limit = config.refreshTokenLimit.takeIf { it != 0 },
            now = config.tokenProvider::now,
        )
    private val pushedAuthorizationRequestStore =
        PushedAuthorizationRequestStore(
            lifetime = Duration.ofSeconds(config.pushedAuthorizationRequestExpiry),
            now = config.tokenProvider::now,
        )

    private val dpop: DPoP? = if (config.dpop) DPoP(config.dpopRequireNonce) else null

    private val requestObjectVerifier =
        config.requestObjectKeys
            .takeIf { it.isNotEmpty() }
            ?.let { RequestObjectVerifier(it, config.tokenProvider::now) }

    private val identityAssertionGrant = config.identityAssertionGrant?.let { IdentityAssertionGrant(it, config.tokenProvider) }

    private val deviceAuthorizationManager =
        DeviceAuthorizationManager(
            lifetime = Duration.ofSeconds(config.deviceCodeExpiry),
            pollingInterval = Duration.ofSeconds(config.devicePollingInterval),
            now = config.tokenProvider::now,
        )

    private val deviceCodeGrantHandlers: Map<GrantType, GrantHandler> =
        if (config.deviceAuthorizationGrant) {
            mapOf(DEVICE_CODE to DeviceCodeGrantHandler(config.tokenProvider, refreshTokenManager, deviceAuthorizationManager, ::pollTokenCallback, dpop))
        } else {
            emptyMap()
        }

    private val grantHandlers: Map<GrantType, GrantHandler> =
        mapOf(
            AUTHORIZATION_CODE to
                AuthorizationCodeHandler(
                    config.tokenProvider,
                    refreshTokenManager,
                    ::pollTokenCallback,
                    codeLimit = config.authorizationCodeLimit.takeIf { it != 0 },
                    dpop = dpop,
                ),
            CLIENT_CREDENTIALS to ClientCredentialsGrantHandler(config.tokenProvider),
            JWT_BEARER to JwtBearerGrantHandler(config.tokenProvider, dropInheritedKeyBinding = config.dpop, identityAssertionGrant = identityAssertionGrant),
            TOKEN_EXCHANGE to
                TokenExchangeGrantHandler(config.tokenProvider, dropInheritedKeyBinding = config.dpop, identityAssertionGrant = identityAssertionGrant),
            REFRESH_TOKEN to
                RefreshTokenGrantHandler(config.tokenProvider, refreshTokenManager, config.rotateRefreshToken, dpop, ::pollTokenCallback),
            PASSWORD to PasswordGrantHandler(config.tokenProvider),
        ) + deviceCodeGrantHandlers

    // RFC 9207 iss, which clients identified by a metadata document URL must get
    private fun OAuth2HttpRequest.issuer(): Issuer? =
        if (config.authorizationResponseIssuer || config.clientIdMetadataDocument) Issuer(url.toIssuerUrl().toString()) else null

    private val clientRegistry = ClientRegistry(config)
    private val clientAuthenticator = ClientAuthenticator(clientRegistry, config.tokenProvider::now)
    private val clientRegistration =
        ClientRegistrationEndpoint(clientRegistry, refreshTokenManager) { config.tokenProvider.getAlgorithm() }

    private fun OAuth2HttpRequest.asValidRegisteredAuthorizationRequest(): AuthorizationRequest {
        val authRequest = asValidAuthorizationRequest()
        val clientId = authRequest.clientID.value
        val client = clientRegistry.find(url.issuerId(), clientId, url.toIssuerUrl().toString()) ?: return authRequest
        if (!client.allowsRedirectUri(authRequest.redirectionURI)) invalidRequest("redirect_uri is not registered for this client")
        if (AUTHORIZATION_CODE.value !in client.grantTypes) {
            val message = "the client is not registered for the authorization_code grant"
            throw OAuth2Exception(OAuth2Error.UNAUTHORIZED_CLIENT.setDescription(message), message)
        }
        return authRequest
    }

    private val exceptionHandler: ExceptionHandler = { request, error ->
        val msg = ErrorObject.removeIllegalChars(error.message.orEmpty())
        val errorObject: ErrorObject =
            when (error) {
                is OAuth2Exception -> error.errorObject
                is DPoPException -> error.errorObject
                is ParseException -> error.errorObject ?: OAuth2Error.INVALID_REQUEST.setDescription("failed to parse request: $msg")
                is GeneralException -> error.errorObject
                else -> null
            } ?: OAuth2Error.SERVER_ERROR.setDescription("unexpected exception with message: $msg")
        if (errorObject.code == OAuth2Error.SERVER_ERROR_CODE) {
            log.error(error) { "received exception when handling ${request.method} ${request.url}" }
        } else {
            val details =
                error.message
                    ?.takeIf { it.isNotBlank() && it != errorObject.description }
                    ?.let { " ($it)" }
                    .orEmpty()
            val message = "${request.method} ${request.url} failed with ${errorObject.code}: ${errorObject.description}$details".escapeLineBreaks()
            if (log.isDebugEnabled()) log.info(error) { message } else log.info { message }
        }
        request.authorizationErrorResponse(errorObject)
            ?: (error as? DPoPException)?.let { oauth2Error(errorObject).withHeaders(it.headers) }
            ?: oauth2Error(errorObject)
                .let { response ->
                    request.wwwAuthenticate(errorObject)?.let { response.withHeader(HttpHeaderNames.WWW_AUTHENTICATE.toString(), it) } ?: response
                }
    }

    private val authorizationErrorCodes =
        setOf(
            OAuth2Error.INVALID_REQUEST,
            OAuth2Error.UNAUTHORIZED_CLIENT,
            OAuth2Error.ACCESS_DENIED,
            OAuth2Error.UNSUPPORTED_RESPONSE_TYPE,
            OAuth2Error.INVALID_SCOPE,
            OAuth2Error.INVALID_TARGET,
            OAuth2Error.SERVER_ERROR,
            OAuth2Error.TEMPORARILY_UNAVAILABLE,
            OAuth2Error.REQUEST_NOT_SUPPORTED,
            OAuth2Error.REQUEST_URI_NOT_SUPPORTED,
            OAuth2Error.INVALID_REQUEST_URI,
            OAuth2Error.INVALID_REQUEST_OBJECT,
        ).map { it.code }

    private fun OAuth2HttpRequest.authorizationErrorResponse(errorObject: ErrorObject): OAuth2HttpResponse? {
        if (!url.isAuthorizationEndpointUrl() || errorObject.code !in authorizationErrorCodes) return null
        val pushedRequest = runCatching { withPushedParameters() }.getOrDefault(this)
        val effectiveRequest = runCatching { pushedRequest.withRequestObjectParameters() }.getOrDefault(pushedRequest)
        val parseResult = runCatching { effectiveRequest.asAuthorizationRequest() }
        val authRequest = parseResult.getOrNull()
        val parseException = parseResult.exceptionOrNull() as? ParseException
        val clientId = authRequest?.clientID ?: parseException?.clientID ?: return null
        val redirectUri = authRequest?.redirectionURI ?: parseException?.redirectionURI ?: return null
        if (!redirectUri.isAbsolute) return null
        if (!clientRegistry.mayRedirectTo(url.issuerId(), clientId.value, url.toIssuerUrl().toString(), redirectUri)) return null
        val responseMode = authRequest?.impliedResponseMode() ?: parseException?.responseMode ?: ResponseMode.QUERY
        if (responseMode !in SUPPORTED_RESPONSE_MODES) return null
        if (responseMode == ResponseMode.FORM_POST && !redirectUri.isHttp()) return null
        val state = authRequest?.state ?: parseException?.state
        return authenticationError(AuthenticationErrorResponse(redirectUri, errorObject, state, issuer(), responseMode))
    }

    private fun String.escapeLineBreaks(): String = replace("\r", "\\r").replace("\n", "\\n")

    private fun OAuth2HttpRequest.wwwAuthenticate(error: ErrorObject): String? {
        if (error.httpStatusCode != 401) return null
        return when (error.code) {
            BearerTokenError.INVALID_TOKEN.code -> {
                // a request without a token gets a challenge without an error code
                if (headers["Authorization"]?.startsWith("Bearer ", ignoreCase = true) == true) {
                    "Bearer error=\"${error.code}\""
                } else {
                    "Bearer"
                }
            }

            OAuth2Error.INVALID_CLIENT.code -> {
                headers["Authorization"]
                    ?.substringBefore(" ")
                    ?.takeIf { it.isNotBlank() }
                    ?.let { scheme -> "$scheme realm=\"${url.toIssuerUrl()}\"" }
            }

            else -> {
                null
            }
        }
    }

    val authorizationServer: Route =
        routes {
            exceptionHandler(exceptionHandler)
            interceptors(corsInterceptor())
            if (config.authzen != null) interceptors(AuthZenRequestIdInterceptor())
            wellKnown()
            jwks()
            authorization()
            token()
            pushedAuthorizationRequest()
            if (config.deviceAuthorizationGrant) {
                deviceAuthorization(config, deviceAuthorizationManager) {
                    it.authenticateClient(DEVICE_CODE)
                    it.identifiedClientIdOrFail()
                }
            }
            endSession()
            revocation(refreshTokenManager)
            userInfo(config.tokenProvider, dpop)
            introspect(config.tokenProvider, config.dpop)
            config.authzen?.let { authZen(it) }
            if (config.dynamicClientRegistration) clientRegistration.routes(this)
            preflight()
            staticAssets()
            get("/favicon.ico") { OAuth2HttpResponse(status = 200) }
            attach(debuggerRequestHandler.route)
        }

    private fun corsInterceptor() =
        if (config.dynamicClientRegistration) CorsInterceptor(listOf("POST", "GET", "PUT", "DELETE", "OPTIONS")) else CorsInterceptor()

    fun enqueueTokenCallback(oAuth2TokenCallback: OAuth2TokenCallback) = tokenCallbackQueue.add(oAuth2TokenCallback)

    private fun Route.Builder.wellKnown() =
        get(OIDC_WELL_KNOWN, OAUTH2_WELL_KNOWN) {
            log.debug { "returning well-known json data for url=${it.url}" }
            json(
                it
                    .toWellKnown()
                    .copy(
                        idTokenSigningAlgValuesSupported = listOf(config.tokenProvider.getAlgorithm().name),
                        authorizationResponseIssParameterSupported = config.authorizationResponseIssuer.takeIf { enabled -> enabled },
                        dpopSigningAlgValuesSupported = DPoP.SIGNING_ALGORITHMS.map { alg -> alg.name }.takeIf { config.dpop },
                        pushedAuthorizationRequestEndpoint =
                            it.url
                                .toPushedAuthorizationRequestUrl()
                                .toString()
                                .takeIf { config.pushedAuthorizationRequests },
                        requestParameterSupported = requestObjectVerifier?.let { true },
                        requestObjectSigningAlgValuesSupported =
                            requestObjectVerifier?.let { RequestObjectVerifier.SIGNING_ALGORITHMS.map { algorithm -> algorithm.name } },
                    ).withClientMetadata(it)
                    .withPrivateKeyJwt()
                    .withIdentityAssertionGrant()
                    .withDeviceAuthorization(it),
            )
        }

    private fun WellKnown.withClientMetadata(request: OAuth2HttpRequest): WellKnown {
        if (!clientRegistry.enabled) return this
        val registration = config.dynamicClientRegistration
        // clients that are not known may keep sending a secret
        return copy(
            registrationEndpoint =
                request.url
                    .toRegistrationEndpointUrl(request.url.toIssuerUrl())
                    .toString()
                    .takeIf { registration },
            tokenEndpointAuthMethodsSupported = if (registration) AuthMethod.all else AuthMethod.all - AuthMethod.CLIENT_SECRET_JWT,
            tokenEndpointAuthSigningAlgValuesSupported =
                if (registration) SECRET_ASSERTION_ALGORITHMS + CLIENT_ASSERTION_ALGORITHMS else CLIENT_ASSERTION_ALGORITHMS,
            clientIdMetadataDocumentSupported = true.takeIf { config.clientIdMetadataDocument },
            authorizationResponseIssParameterSupported =
                true.takeIf { config.authorizationResponseIssuer || config.clientIdMetadataDocument },
        )
    }

    private fun WellKnown.withDeviceAuthorization(request: OAuth2HttpRequest): WellKnown {
        if (!config.deviceAuthorizationGrant) return this
        return copy(
            deviceAuthorizationEndpoint =
                request.url
                    .toDeviceAuthorizationEndpointUrl()
                    .toString(),
            grantTypesSupported = grantHandlers.keys.map(GrantType::getValue).sorted(),
        )
    }

    private fun WellKnown.withPrivateKeyJwt(): WellKnown {
        if (clientAssertionValidator == null) return this
        val methods = listOf(AuthMethod.CLIENT_SECRET_BASIC, AuthMethod.CLIENT_SECRET_POST, AuthMethod.PRIVATE_KEY_JWT, AuthMethod.NONE)
        return copy(
            tokenEndpointAuthMethodsSupported = (tokenEndpointAuthMethodsSupported.orEmpty() + methods).distinct(),
            tokenEndpointAuthSigningAlgValuesSupported =
                (tokenEndpointAuthSigningAlgValuesSupported.orEmpty() + CLIENT_ASSERTION_ALGORITHMS).distinct(),
        )
    }

    // registered and metadata document clients are held to their metadata, clientAssertionKeys covers the others
    private fun OAuth2HttpRequest.authenticateClient(grantType: GrantType? = null) {
        requireWellFormedBasicAuthentication()
        if (!clientAuthenticator.authenticate(this, grantType)) {
            clientAssertionValidator?.validate(this, url.toIssuerUrl().toString())
        }
    }

    private fun WellKnown.withIdentityAssertionGrant(): WellKnown {
        if (identityAssertionGrant == null) return this
        return copy(
            grantTypesSupported = grantHandlers.keys.map { it.value }.sorted(),
            identityChainingRequestedTokenTypesSupported = listOf(ID_JAG_TOKEN_TYPE),
            authorizationGrantProfilesSupported = listOf(ID_JAG_GRANT_PROFILE),
        )
    }

    private fun Route.Builder.jwks() =
        get(JWKS) {
            log.debug { "handle jwks request on url=${it.url}" }
            val issuerId = it.url.issuerId()
            val jwkSet = config.tokenProvider.publicJwkSet(issuerId)
            json(jwkSet.toJSONObject())
        }

    private fun Route.Builder.authorization() =
        apply {
            val authorizationCodeHandler = grantHandlers[AUTHORIZATION_CODE] as AuthorizationCodeHandler
            get(AUTHORIZATION) { authorize(it, authorizationCodeHandler) }
            post(AUTHORIZATION) {
                if (it.isFormPostedAuthorizationRequest()) {
                    authorize(it, authorizationCodeHandler)
                } else {
                    val authRequest = it.withPushedParameters().withRequestObjectParameters().asValidRegisteredAuthorizationRequest()
                    if (config.dpop) authRequest.requireWellFormedDpopKey()
                    val login: Login = loginRequestHandler.loginSubmit(it)
                    it.consumeRequestUri()
                    authenticationSuccess(authorizationCodeHandler.authorizationCodeResponse(it.url.issuerId(), authRequest, login, it.issuer()))
                }
            }
        }

    private fun authorize(
        request: OAuth2HttpRequest,
        authorizationCodeHandler: AuthorizationCodeHandler,
    ): OAuth2HttpResponse {
        val authRequest = request.withPushedParameters().withRequestObjectParameters().asValidRegisteredAuthorizationRequest()
        if (config.dpop) authRequest.requireWellFormedDpopKey()
        return when {
            config.interactiveLogin && authRequest.isPromptNone() -> {
                request.consumeRequestUri()
                authenticationError(authRequest.loginRequired(request.issuer()))
            }

            (config.interactiveLogin || authRequest.isLoginPrompt()) && request.isFormPostedAuthorizationRequest() -> {
                seeOther(request.authorizationRequestUrl().toString())
            }

            config.interactiveLogin || authRequest.isLoginPrompt() -> {
                html(loginRequestHandler.loginHtml(request))
            }

            else -> {
                request.consumeRequestUri()
                authenticationSuccess(authorizationCodeHandler.authorizationCodeResponse(request.url.issuerId(), authRequest, issuer = request.issuer()))
            }
        }
    }

    private fun Route.Builder.pushedAuthorizationRequest() =
        apply {
            if (config.pushedAuthorizationRequests) {
                post(PUSHED_AUTHORIZATION_REQUEST) {
                    log.debug { "handle pushed authorization request on url=${it.url}" }
                    // verified first, so that a nonce challenge does not use up the jti of a client assertion
                    val proofKey = dpop?.verifyTokenRequest(it)
                    it.authenticateClient()
                    val clientId = it.identifiedClientIdOrFail()
                    val pushed = it.pushedParameters(clientId, proofKey)
                    val requestUri = pushedAuthorizationRequestStore.push(pushed, clientId, it.url.issuerId())
                    json(PushedAuthorizationResponse(requestUri, pushedAuthorizationRequestStore.lifetime.seconds))
                        .copy(status = 201)
                        .withNoStore()
                }
            }
        }

    // the parameters are stored as resolved, so a short-lived request object only has to be valid while it is pushed
    private fun OAuth2HttpRequest.pushedParameters(
        clientId: String,
        proofKey: String?,
    ): String {
        if (!formParameters.get("request_uri").isNullOrBlank()) invalidRequest("request_uri must not be pushed")
        val formUrl =
            url
                .toAuthorizationEndpointUrl()
                .newBuilder()
                .encodedQuery(body.orEmpty())
                .apply { clientAuthenticationParameters.forEach { removeAllQueryParameters(it) } }
                .build()
        if (formUrl.queryParameter("client_id").let { it != null && it != clientId }) {
            invalidRequest("client_id does not match the authenticated client")
        }
        // a request object is verified against the client_id, which may only be in the client authentication
        val authorizationUrl =
            formUrl
                .newBuilder()
                .setQueryParameter("client_id", clientId)
                .build()
        val resolved = copy(method = "GET", originalUrl = authorizationUrl, body = null).withRequestObjectParameters()
        val authRequest = resolved.asValidRegisteredAuthorizationRequest()
        if (config.dpop) authRequest.requireWellFormedDpopKey()
        return resolved
            .authorizationRequestUrl()
            .boundTo(authRequest, proofKey)
            .encodedQuery
            .orEmpty()
    }

    // RFC 9449 section 10.1: a proof sent with a pushed request binds the code like dpop_jkt does
    private fun HttpUrl.boundTo(
        authRequest: AuthorizationRequest,
        proofKey: String?,
    ): HttpUrl {
        if (proofKey == null) return this
        val requested = authRequest.dPoPJWKThumbprintConfirmation?.value?.toString()
        if (requested != null && requested != proofKey) invalidRequest("dpop_jkt does not match the key of the DPoP proof")
        return newBuilder().setQueryParameter("dpop_jkt", proofKey).build()
    }

    private fun OAuth2HttpRequest.pushedRequestUri(): String? =
        authorizationRequestUrl()
            .queryParameter("request_uri")
            ?.takeIf { config.pushedAuthorizationRequests && it.startsWith(PushedAuthorizationRequestStore.REQUEST_URI_PREFIX) }

    /**
     * Replaces every parameter of an authorization request that refers to a pushed request with the pushed ones.
     */
    private fun OAuth2HttpRequest.withPushedParameters(): OAuth2HttpRequest {
        val requestUri = pushedRequestUri() ?: return this
        val parameters = authorizationRequestUrl()
        val clientId = parameters.queryParameter("client_id") ?: missingParameter("client_id")
        if (!parameters.queryParameter("request").isNullOrBlank()) invalidRequest("request and request_uri cannot be combined")
        val pushed =
            pushedAuthorizationRequestStore
                .find(requestUri)
                ?.takeIf { it.clientId == clientId && it.issuerId == url.issuerId() }
                ?: invalidRequestUri()
        val pushedUrl =
            originalUrl
                .newBuilder()
                .encodedQuery(pushed.encodedParameters)
                .build()
        return copy(method = "GET", originalUrl = pushedUrl, body = null)
    }

    private fun OAuth2HttpRequest.consumeRequestUri() {
        val requestUri = pushedRequestUri() ?: return
        pushedAuthorizationRequestStore.consume(requestUri) ?: invalidRequestUri()
    }

    /**
     * Replaces every parameter of an authorization request that has a request object with the ones signed by the client.
     */
    private fun OAuth2HttpRequest.withRequestObjectParameters(): OAuth2HttpRequest {
        val verifier = requestObjectVerifier ?: return this
        val parameters = authorizationRequestUrl()
        val requestObject = parameters.queryParameter("request")?.takeIf { it.isNotBlank() } ?: return this
        if (!parameters.queryParameter("request_uri").isNullOrBlank()) requestUriNotSupported()
        val clientId = parameters.queryParameter("client_id") ?: missingParameter("client_id")
        val signedUrl =
            originalUrl
                .newBuilder()
                .query(null)
                .apply {
                    verifier
                        .parameters(requestObject, clientId, url.toIssuerUrl().toString())
                        .forEach { (name, values) -> values.forEach { addQueryParameter(name, it) } }
                }.build()
        return copy(method = "GET", originalUrl = signedUrl, body = null)
    }

    private fun Route.Builder.endSession() =
        any(END_SESSION) {
            log.debug { "handle end session request $it" }
            it.endSessionParameter("post_logout_redirect_uri")?.let { postLogoutRedirectUri ->
                it.endSessionParameter("state")?.let { state ->
                    val separator = if ("?" in postLogoutRedirectUri) "&" else "?"
                    val encodedState = URLEncoder.encode(state, Charsets.UTF_8).replace("+", "%20")
                    redirect("$postLogoutRedirectUri${separator}state=$encodedState")
                } ?: redirect(postLogoutRedirectUri)
            } ?: html("logged out")
        }

    private fun OAuth2HttpRequest.endSessionParameter(name: String): String? = url.queryParameter(name) ?: formParameterAsSent(name).takeIf { method == "POST" }

    private fun OAuth2HttpRequest.formParameterAsSent(name: String): String? =
        body
            ?.split("&")
            ?.map { it.split("=", limit = 2) }
            ?.firstOrNull { it.size == 2 && it[0].urlDecode() == name }
            ?.let { it[1].urlDecode() }

    private fun Route.Builder.revocation(refreshTokenManager: RefreshTokenManager) =
        post(REVOKE) {
            log.debug { "handle revocation request $it" }
            it.authenticateClient()
            val clientId = it.identifiedClientIdOrFail()
            val token: RefreshToken = it.formParameters.get("token") ?: missingParameter("token")
            when (val hint = it.formParameters.get("token_type_hint")) {
                null, "refresh_token", "access_token" -> {
                    refreshTokenManager.revoke(token, clientId)
                }

                else -> {
                    throw OAuth2Exception(
                        ErrorObject("unsupported_token_type", ErrorObject.removeIllegalChars("unsupported token type: $hint"), 400),
                        "unsupported token type: $hint",
                    )
                }
            }
            OAuth2HttpResponse(status = 200)
        }

    private fun OAuth2HttpRequest.identifiedClientIdOrFail(): String {
        requireWellFormedBasicAuthentication()
        return requestingClientId(ClientAuthentication.parse(asNimbusHTTPRequest()), formParameters.get("client_id"))
            ?: invalidClient("client authentication or client_id is required")
    }

    private fun OAuth2HttpRequest.requireWellFormedBasicAuthentication() {
        val authorization = headers["Authorization"]?.trim() ?: return
        if (!authorization.substringBefore(" ").equals("Basic", ignoreCase = true)) return
        if (runCatching { ClientSecretBasic.parse(authorization) }.isFailure) {
            invalidClient("malformed Basic client authentication")
        }
    }

    private fun Route.Builder.token() =
        apply {
            post(TOKEN) {
                log.debug { "handle token request $it" }
                it.requireWellFormedBasicAuthentication()
                val grantType = it.grantType()
                val issuerId = it.url.issuerId()
                // verified before the client, so that a nonce challenge does not use up the jti of its assertion,
                // and before an enqueued callback is taken, so that a rejected proof does not consume it
                val proofKey = dpop?.verifyTokenRequest(it)
                it.authenticateClient(grantType)
                val tokenCallback: OAuth2TokenCallback =
                    if (grantType in grantsThatTakeEnqueuedCallbackAfterValidation) {
                        configuredTokenCallbackOrDefault(issuerId)
                    } else {
                        pollTokenCallback(issuerId) ?: configuredTokenCallbackOrDefault(issuerId)
                    }
                val grantHandler: GrantHandler = grantHandlers[grantType] ?: unsupportedGrantType(grantType)
                val tokenResponse = grantHandler.tokenResponse(it, it.url.toIssuerUrl(), tokenCallback)
                // an ID-JAG is not an access token, and redeeming one with a key binding is refused
                val bindingKey = proofKey?.takeIf { tokenResponse.issuedTokenType != ID_JAG_TOKEN_TYPE }
                json(bindingKey?.let { key -> tokenResponse.boundTo(key, issuerId) } ?: tokenResponse).withNoStore()
            }
        }

    private fun OAuth2TokenResponse.boundTo(
        proofKey: String,
        issuerId: String,
    ): OAuth2TokenResponse {
        val boundToken = config.tokenProvider.bindToKey(checkNotNull(accessToken), issuerId, proofKey)
        return copy(tokenType = DPOP, accessToken = boundToken.serialize())
    }

    private fun Route.Builder.staticAssets() =
        apply {
            if (config.staticAssetsPath != null) {
                val staticAssets = ResourceLocation.of(config.staticAssetsPath)
                require(staticAssets.isUsable) { "staticAssetsPath must not be blank, the classpath root or outside the classpath" }
                get("/static/*") {
                    val path =
                        it.url.pathSegments
                            .drop(1)
                            .joinToString("/")
                    val relativeAssetPath = Paths.get(path).normalize().joinToString("/")
                    val asset = staticAssets.readAsset(relativeAssetPath)

                    if (asset != null) {
                        OAuth2HttpResponse(status = 200, bytesBody = asset.bytes, headers = Headers.headersOf("Content-Type", asset.contentType))
                    } else {
                        OAuth2HttpResponse(status = 404, body = "not found")
                    }
                }
            }
        }

    private fun Route.Builder.preflight() = options { OAuth2HttpResponse(status = 204) }

    private fun pollTokenCallback(issuerId: String): OAuth2TokenCallback? =
        synchronized(tokenCallbackQueue) {
            if (tokenCallbackQueue.peek()?.issuerId() == issuerId) tokenCallbackQueue.poll() else null
        }

    private fun configuredTokenCallbackOrDefault(issuerId: String): OAuth2TokenCallback =
        config.tokenCallbacks.firstOrNull { it.issuerId() == issuerId }
            ?: DefaultOAuth2TokenCallback(issuerId = issuerId)
}
