package no.nav.security.mock.oauth2

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.JWKSet
import no.nav.security.mock.oauth2.authzen.AuthZenConfig
import no.nav.security.mock.oauth2.http.MockWebServerWrapper
import no.nav.security.mock.oauth2.http.NettyWrapper
import no.nav.security.mock.oauth2.http.OAuth2HttpServer
import no.nav.security.mock.oauth2.http.Ssl
import no.nav.security.mock.oauth2.http.SslKeystore
import no.nav.security.mock.oauth2.token.KeyProvider
import no.nav.security.mock.oauth2.token.OAuth2TokenCallback
import no.nav.security.mock.oauth2.token.OAuth2TokenProvider
import no.nav.security.mock.oauth2.token.RequestMappingTokenCallback
import tools.jackson.core.JsonParser
import tools.jackson.databind.DeserializationContext
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ValueDeserializer
import tools.jackson.databind.annotation.JsonDeserialize
import tools.jackson.module.kotlin.jacksonObjectMapper
import tools.jackson.module.kotlin.readValue
import java.io.File
import java.time.Instant

/** Settings for the Identity Assertion JWT Authorization Grant (ID-JAG). */
data class IdentityAssertionGrantConfig
    @JvmOverloads
    constructor(
        /** Keys of identity providers outside this server, per issuer identifier. Issuers of this server are always trusted. */
        @JsonDeserialize(contentUsing = OAuth2Config.JwkSetDeserializer::class)
        val trustedIssuers: Map<String, JWKSet> = emptyMap(),
        /** The audiences an ID-JAG can be requested for. Any audience when not set. */
        val allowedAudiences: Set<String>? = null,
    )

data class OAuth2Config
    @JvmOverloads
    constructor(
        val interactiveLogin: Boolean = false,
        val loginPagePath: String? = null,
        val staticAssetsPath: String? = null,
        val rotateRefreshToken: Boolean = false,
        @JsonDeserialize(using = OAuth2TokenProviderDeserializer::class)
        val tokenProvider: OAuth2TokenProvider = OAuth2TokenProvider(),
        @JsonDeserialize(contentAs = RequestMappingTokenCallback::class)
        val tokenCallbacks: Set<OAuth2TokenCallback> = emptySet(),
        @JsonDeserialize(using = OAuth2HttpServerDeserializer::class)
        val httpServer: OAuth2HttpServer = MockWebServerWrapper(),
        val refreshTokenExpiry: Long = DEFAULT_REFRESH_TOKEN_EXPIRY,
        val refreshTokenLimit: Int = DEFAULT_REFRESH_TOKEN_LIMIT,
        val authorizationCodeLimit: Int = DEFAULT_AUTHORIZATION_CODE_LIMIT,
        val authorizationResponseIssuer: Boolean = false,
        val dpop: Boolean = false,
        val dpopRequireNonce: Boolean = false,
        val authzen: AuthZenConfig? = null,
        val dynamicClientRegistration: Boolean = false,
        val clientIdMetadataDocument: Boolean = false,
        val clientMetadataAllowLoopback: Boolean = false,
        val pushedAuthorizationRequests: Boolean = false,
        val pushedAuthorizationRequestExpiry: Long = DEFAULT_PUSHED_AUTHORIZATION_REQUEST_EXPIRY,
        @JsonDeserialize(contentUsing = JwkSetDeserializer::class)
        val requestObjectKeys: Map<String, JWKSet> = emptyMap(),
        /** Public keys per client_id. When set, `private_key_jwt` client assertions are fully validated. */
        @JsonDeserialize(contentUsing = JwkSetDeserializer::class)
        val clientAssertionKeys: Map<String, JWKSet>? = null,
        /** When set, ID-JAGs are issued through Token Exchange and redeemed through the JWT Bearer grant. */
        val identityAssertionGrant: IdentityAssertionGrantConfig? = null,
        val deviceAuthorizationGrant: Boolean = false,
        val deviceCodeExpiry: Long = DEFAULT_DEVICE_CODE_EXPIRY,
        val devicePollingInterval: Long = DEFAULT_DEVICE_POLLING_INTERVAL,
    ) {
        init {
            require(refreshTokenExpiry >= 0) { "refreshTokenExpiry must be 0 (no expiry) or a number of seconds, was $refreshTokenExpiry" }
            require(refreshTokenLimit >= 0) { "refreshTokenLimit must be 0 (no limit) or a positive number, was $refreshTokenLimit" }
            require(authorizationCodeLimit >= 0) {
                "authorizationCodeLimit must be 0 (no limit) or a positive number, was $authorizationCodeLimit"
            }
            require(dpop || !dpopRequireNonce) { "dpopRequireNonce requires dpop to be enabled" }
            require(pushedAuthorizationRequestExpiry > 0) {
                "pushedAuthorizationRequestExpiry must be a positive number of seconds, was $pushedAuthorizationRequestExpiry"
            }
            clientAssertionKeys?.forEach { (clientId, jwkSet) ->
                require(jwkSet.keys.isNotEmpty()) { "clientAssertionKeys must have at least one key for each client, '$clientId' has none" }
            }
            require(deviceCodeExpiry > 0) { "deviceCodeExpiry must be a positive number of seconds, was $deviceCodeExpiry" }
            require(devicePollingInterval >= 0) { "devicePollingInterval must be 0 (no slow_down) or a number of seconds, was $devicePollingInterval" }
        }

        internal class OAuth2TokenProviderDeserializer : ValueDeserializer<OAuth2TokenProvider>() {
            data class ProviderConfig(
                val keyProvider: KeyProviderConfig?,
                val systemTime: String?,
            )

            data class KeyProviderConfig(
                val initialKeys: String?,
                val algorithm: String,
            )

            override fun deserialize(
                p: JsonParser,
                ctxt: DeserializationContext,
            ): OAuth2TokenProvider {
                val node: JsonNode = p.readValueAsTree()
                val config: ProviderConfig =
                    if (!node.isObject) {
                        return OAuth2TokenProvider()
                    } else {
                        ctxt.readTreeAsValue(node, ProviderConfig::class.java)
                    }
                val jwks =
                    config.keyProvider?.initialKeys?.let {
                        listOf(JWK.parse(it))
                    } ?: emptyList()

                val systemTime =
                    config.systemTime?.let {
                        Instant.parse(it)
                    }

                return OAuth2TokenProvider(
                    KeyProvider(
                        jwks,
                        config.keyProvider?.algorithm ?: JWSAlgorithm.RS256.name,
                    ),
                    systemTime,
                )
            }
        }

        internal class JwkSetDeserializer : ValueDeserializer<JWKSet>() {
            override fun deserialize(
                p: JsonParser,
                ctxt: DeserializationContext,
            ): JWKSet = JWKSet.parse(p.readValueAsTree<JsonNode>().toString())
        }

        internal class OAuth2HttpServerDeserializer : ValueDeserializer<OAuth2HttpServer>() {
            enum class ServerType {
                MockWebServerWrapper,
                NettyWrapper,
            }

            data class ServerConfig(
                val type: ServerType,
                val ssl: SslConfig? = null,
            )

            data class SslConfig(
                val keyPassword: String = "",
                val keystoreFile: File? = null,
                val keystoreType: SslKeystore.KeyStoreType = SslKeystore.KeyStoreType.PKCS12,
                val keystorePassword: String = "",
            ) {
                fun ssl() = Ssl(sslKeyStore())

                private fun sslKeyStore() = if (keystoreFile == null) SslKeystore() else SslKeystore(keyPassword, keystoreFile, keystoreType, keystorePassword)
            }

            override fun deserialize(
                p: JsonParser,
                ctxt: DeserializationContext,
            ): OAuth2HttpServer {
                val node: JsonNode = p.readValueAsTree()
                val serverConfig: ServerConfig =
                    if (node.isObject) {
                        ctxt.readTreeAsValue(node, ServerConfig::class.java)
                    } else {
                        ServerConfig(ServerType.valueOf(node.asString()))
                    }
                val ssl: Ssl? = serverConfig.ssl?.ssl()
                return when (serverConfig.type) {
                    ServerType.NettyWrapper -> NettyWrapper(ssl)
                    ServerType.MockWebServerWrapper -> MockWebServerWrapper(ssl)
                }
            }
        }

        companion object {
            const val DEFAULT_REFRESH_TOKEN_EXPIRY: Long = 24 * 60 * 60
            const val DEFAULT_REFRESH_TOKEN_LIMIT: Int = 10_000
            const val DEFAULT_AUTHORIZATION_CODE_LIMIT: Int = 10_000
            const val DEFAULT_PUSHED_AUTHORIZATION_REQUEST_EXPIRY: Long = 600
            const val DEFAULT_DEVICE_CODE_EXPIRY: Long = 10 * 60
            const val DEFAULT_DEVICE_POLLING_INTERVAL: Long = 5

            fun fromJson(json: String): OAuth2Config = jacksonObjectMapper().readValue(json)
        }
    }
