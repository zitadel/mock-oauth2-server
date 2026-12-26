package no.nav.security.mock.oauth2.client

import java.net.URI
import java.time.Instant

internal object AuthMethod {
    const val NONE = "none"
    const val CLIENT_SECRET_BASIC = "client_secret_basic"
    const val CLIENT_SECRET_POST = "client_secret_post"
    const val CLIENT_SECRET_JWT = "client_secret_jwt"
    const val PRIVATE_KEY_JWT = "private_key_jwt"

    val secretBased = setOf(CLIENT_SECRET_BASIC, CLIENT_SECRET_POST, CLIENT_SECRET_JWT)
    val keyBased = setOf(NONE, PRIVATE_KEY_JWT)
    val all = listOf(NONE, CLIENT_SECRET_BASIC, CLIENT_SECRET_POST, CLIENT_SECRET_JWT, PRIVATE_KEY_JWT)
}

/** A client the server knows the metadata of, so requests using its `client_id` are held to that metadata. */
internal data class Client(
    val id: String,
    val metadata: Map<String, Any>,
    val authMethods: Set<String>,
    val fromMetadataDocument: Boolean = false,
    val secret: String? = null,
    val registrationAccessToken: String? = null,
    val issuedAt: Instant? = null,
) {
    val redirectUris: List<String> get() = metadata.strings("redirect_uris")
    val grantTypes: List<String> get() = metadata.strings("grant_types")

    /** Redirect URIs match exactly, except for the port of a loopback redirect of a native or metadata document client. */
    fun allowsRedirectUri(redirectUri: URI): Boolean =
        redirectUris.any { registered ->
            registered == redirectUri.toString() ||
                (mayUseAnyLoopbackPort() && URI(registered).withoutLoopbackPort()?.let { it == redirectUri.withoutLoopbackPort() } == true)
        }

    private fun mayUseAnyLoopbackPort() = fromMetadataDocument || metadata["application_type"] == "native"

    // the raw components, so that an encoded delimiter does not compare equal to a literal one
    private fun URI.withoutLoopbackPort(): List<String?>? =
        if (scheme == "http" && isLoopbackHost(host)) listOf(rawUserInfo, host, rawPath, rawQuery, rawFragment) else null
}

internal fun isLoopbackHost(host: String?): Boolean = host == "localhost" || host == "127.0.0.1" || host == "[::1]"

internal fun Map<String, Any>.strings(name: String): List<String> = (this[name] as? List<*>)?.filterIsInstance<String>().orEmpty()
