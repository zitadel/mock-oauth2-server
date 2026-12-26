package no.nav.security.mock.oauth2.grant

import com.nimbusds.oauth2.sdk.TokenRequest
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.security.mock.oauth2.login.Login
import no.nav.security.mock.oauth2.token.OAuth2TokenCallback
import no.nav.security.mock.oauth2.token.RequestMappingTokenCallback
import tools.jackson.core.JacksonException
import tools.jackson.databind.ObjectMapper
import tools.jackson.module.kotlin.jacksonObjectMapper
import tools.jackson.module.kotlin.readValue

private val log = KotlinLogging.logger {}
private val jsonMapper: ObjectMapper = jacksonObjectMapper()

internal class LoginOAuth2TokenCallback(
    val login: Login,
    val oAuth2TokenCallback: OAuth2TokenCallback,
) : OAuth2TokenCallback {
    private val resolvedDelegate: OAuth2TokenCallback =
        when (oAuth2TokenCallback) {
            is RequestMappingTokenCallback -> {
                oAuth2TokenCallback.withExtraMatchParams(mapOf(RequestMappingTokenCallback.SUBJECT_PARAM to login.username))
            }

            else -> {
                oAuth2TokenCallback
            }
        }

    private val subjectResolver: (TokenRequest) -> String =
        when (oAuth2TokenCallback) {
            is RequestMappingTokenCallback -> { req -> resolvedDelegate.subject(req) ?: login.username }
            else -> { _ -> login.username }
        }

    override fun issuerId(): String = resolvedDelegate.issuerId()

    override fun subject(tokenRequest: TokenRequest): String = subjectResolver(tokenRequest)

    override fun typeHeader(tokenRequest: TokenRequest): String = resolvedDelegate.typeHeader(tokenRequest)

    override fun audience(tokenRequest: TokenRequest): List<String> = resolvedDelegate.audience(tokenRequest)

    override fun addClaims(tokenRequest: TokenRequest): Map<String, Any> =
        resolvedDelegate.addClaims(tokenRequest).toMutableMap().apply {
            // Claim precedence: mapping/callback claims win over login-page claims.
            // login.claims can add new claims but cannot overwrite claims already set by the mapping.
            login.claims?.let {
                try {
                    jsonMapper
                        .readTree(it)
                        .properties()
                        .forEach { field ->
                            putIfAbsent(field.key, jsonMapper.readValue(field.value.toString()))
                        }
                } catch (exception: JacksonException) {
                    log.warn { "claims value $it could not be processed as JSON, details: ${exception.message}" }
                }
            }
        }

    override fun tokenExpiry(): Long = resolvedDelegate.tokenExpiry()
}
