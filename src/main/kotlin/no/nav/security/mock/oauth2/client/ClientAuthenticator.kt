package no.nav.security.mock.oauth2.client

import com.nimbusds.jose.crypto.MACVerifier
import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory
import com.nimbusds.jose.jwk.AsymmetricJWK
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.oauth2.sdk.GrantType
import com.nimbusds.oauth2.sdk.OAuth2Error
import com.nimbusds.oauth2.sdk.ParseException
import com.nimbusds.oauth2.sdk.auth.ClientAuthentication
import com.nimbusds.oauth2.sdk.auth.ClientSecretBasic
import com.nimbusds.oauth2.sdk.auth.ClientSecretJWT
import com.nimbusds.oauth2.sdk.auth.ClientSecretPost
import com.nimbusds.oauth2.sdk.auth.PrivateKeyJWT
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.clientauth.UsedJwtIds
import no.nav.security.mock.oauth2.extensions.issuerId
import no.nav.security.mock.oauth2.extensions.toIssuerUrl
import no.nav.security.mock.oauth2.extensions.toTokenEndpointUrl
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import no.nav.security.mock.oauth2.http.objectMapper
import no.nav.security.mock.oauth2.invalidClient
import java.security.MessageDigest
import java.security.PublicKey
import java.time.Instant

private const val MAX_JWKS_BYTES = 64 * 1024
private const val CLOCK_SKEW_SECONDS = 60L

/**
 * Holds requests of a known client to the authentication method and grant types of its metadata.
 * [authenticate] returns false for a client it does not know.
 */
internal class ClientAuthenticator(
    private val registry: ClientRegistry,
    private val now: () -> Instant,
) {
    private val usedIds = UsedJwtIds(now)

    fun authenticate(
        request: OAuth2HttpRequest,
        grantType: GrantType? = null,
    ): Boolean {
        if (!registry.enabled) return false
        val authentication = request.clientAuthentication()
        val claimedIds = listOfNotNull(authentication?.clientID?.value, request.formParameters.get("client_id")).distinct()
        val issuer = request.url.toIssuerUrl().toString()
        val client = claimedIds.firstNotNullOfOrNull { registry.find(request.url.issuerId(), it, issuer) } ?: return false
        if (claimedIds.size > 1) invalidClient("client_id does not match the client authentication")

        val method = authentication.methodName()
        if (method !in client.authMethods) {
            invalidClient("the client must authenticate with ${client.authMethods.joinToString(" or ")}")
        }
        when (authentication) {
            is ClientSecretBasic -> client.requireSecret(authentication.clientSecret.value)
            is ClientSecretPost -> client.requireSecret(authentication.clientSecret.value)
            is ClientSecretJWT -> client.verifySecretJwt(authentication.clientAssertion, request)
            is PrivateKeyJWT -> client.verifyPrivateKeyJwt(authentication.clientAssertion, request)
        }
        if (grantType != null && grantType.value !in client.grantTypes) {
            val message = "the client is not registered for the grant type ${grantType.value}"
            throw OAuth2Exception(OAuth2Error.UNAUTHORIZED_CLIENT.setDescription(message), message)
        }
        return true
    }

    private fun OAuth2HttpRequest.clientAuthentication(): ClientAuthentication? =
        try {
            ClientAuthentication.parse(asNimbusHTTPRequest())
        } catch (e: ParseException) {
            if (formParameters.get("client_assertion") == null && formParameters.get("client_assertion_type") == null) throw e
            invalidClient("malformed client_assertion")
        }

    private fun ClientAuthentication?.methodName(): String =
        when (this) {
            null -> AuthMethod.NONE
            else -> method.value
        }

    private fun Client.requireSecret(presented: String) {
        if (secret == null || !MessageDigest.isEqual(secret.toByteArray(), presented.toByteArray())) {
            invalidClient("wrong client secret")
        }
    }

    private fun Client.verifySecretJwt(
        assertion: SignedJWT,
        request: OAuth2HttpRequest,
    ) {
        val secret = secret ?: invalidClient("the client has no secret")
        val verified = runCatching { assertion.verify(MACVerifier(secret)) }.getOrDefault(false)
        verifyAssertion(assertion, verified, request)
    }

    private fun Client.verifyPrivateKeyJwt(
        assertion: SignedJWT,
        request: OAuth2HttpRequest,
    ) {
        val kid = assertion.header.keyID
        val verified =
            jwkSet()
                .keys
                .filter { kid == null || it.keyID == kid }
                .filterIsInstance<AsymmetricJWK>()
                .any { key ->
                    runCatching {
                        val publicKey: PublicKey = key.toPublicKey()
                        assertion.verify(DefaultJWSVerifierFactory().createJWSVerifier(assertion.header, publicKey))
                    }.getOrDefault(false)
                }
        verifyAssertion(assertion, verified, request)
    }

    private fun Client.jwkSet(): JWKSet =
        runCatching {
            val jwks = metadata["jwks"]?.let { objectMapper.writeValueAsString(it) }
            JWKSet.parse(jwks ?: registry.fetcher.fetch(metadata.getValue("jwks_uri") as String, MAX_JWKS_BYTES))
        }.getOrElse { invalidClient("the keys of the client could not be loaded") }

    private fun Client.verifyAssertion(
        assertion: SignedJWT,
        signatureVerified: Boolean,
        request: OAuth2HttpRequest,
    ) {
        val requiredAlgorithm = metadata["token_endpoint_auth_signing_alg"]
        if (requiredAlgorithm != null && assertion.header.algorithm.name != requiredAlgorithm) {
            invalidClient("client_assertion must be signed with $requiredAlgorithm")
        }
        if (!signatureVerified) invalidClient("invalid client_assertion signature")

        val claims = assertion.jwtClaimsSet
        val audiences = setOf(request.url.toIssuerUrl().toString(), request.url.toTokenEndpointUrl().toString(), request.url.toString())
        val expiry = claims.expirationTime?.toInstant()
        if (claims.issuer != id || claims.subject != id) invalidClient("client_assertion iss and sub must be the client_id")
        if (claims.audience.size != 1 || claims.audience.first() !in audiences) invalidClient("invalid client_assertion audience")
        val time = now()
        if (expiry == null || expiry.isBefore(time.minusSeconds(CLOCK_SKEW_SECONDS))) {
            invalidClient("client_assertion is expired")
        }
        if (claims.notBeforeTime?.toInstant()?.isAfter(time.plusSeconds(CLOCK_SKEW_SECONDS)) == true) {
            invalidClient("client_assertion is not valid yet")
        }
        val jwtId = claims.jwtid ?: return
        if (!usedIds.add(request.url.toIssuerUrl().toString(), id, jwtId, expiry)) invalidClient("client_assertion jti has already been used")
    }
}
