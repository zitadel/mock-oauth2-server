package no.nav.security.mock.oauth2.client

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.oauth2.sdk.ErrorObject
import com.nimbusds.oauth2.sdk.GrantType
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.clientauth.CLIENT_ASSERTION_SIGNING_ALGORITHMS
import no.nav.security.mock.oauth2.http.objectMapper
import java.net.URI

internal val SUPPORTED_GRANT_TYPES: Set<String> =
    setOf(
        GrantType.AUTHORIZATION_CODE,
        GrantType.CLIENT_CREDENTIALS,
        GrantType.JWT_BEARER,
        GrantType.TOKEN_EXCHANGE,
        GrantType.REFRESH_TOKEN,
        GrantType.PASSWORD,
    ).map { it.value }.toSet()

internal fun supportedGrantTypes(deviceAuthorizationGrant: Boolean): Set<String> =
    if (deviceAuthorizationGrant) SUPPORTED_GRANT_TYPES + GrantType.DEVICE_CODE.value else SUPPORTED_GRANT_TYPES

internal val CLIENT_ASSERTION_ALGORITHMS = CLIENT_ASSERTION_SIGNING_ALGORITHMS.map { it.name }
internal val SECRET_ASSERTION_ALGORITHMS = listOf("HS256", "HS384", "HS512")

private val stringFields =
    setOf(
        "application_type",
        "client_name",
        "client_uri",
        "id_token_signed_response_alg",
        "initiate_login_uri",
        "jwks_uri",
        "logo_uri",
        "policy_uri",
        "request_object_encryption_alg",
        "request_object_encryption_enc",
        "request_object_signing_alg",
        "scope",
        "sector_identifier_uri",
        "software_id",
        "software_version",
        "subject_type",
        "token_endpoint_auth_method",
        "token_endpoint_auth_signing_alg",
        "tos_uri",
    )
private val stringArrayFields =
    setOf(
        "contacts",
        "default_acr_values",
        "grant_types",
        "redirect_uris",
        "request_uris",
        "response_types",
        "token_endpoint_auth_methods_supported",
    )
private val humanReadableFields = setOf("client_name", "client_uri", "logo_uri", "policy_uri", "tos_uri")
private val unsupportedFields =
    setOf(
        "id_token_encrypted_response_alg",
        "id_token_encrypted_response_enc",
        "userinfo_signed_response_alg",
        "userinfo_encrypted_response_alg",
        "userinfo_encrypted_response_enc",
    )

internal fun invalidClientMetadata(description: String): Nothing = metadataError("invalid_client_metadata", description)

internal fun invalidRedirectUri(description: String): Nothing = metadataError("invalid_redirect_uri", description)

private fun metadataError(
    code: String,
    description: String,
): Nothing = throw OAuth2Exception(ErrorObject(code, ErrorObject.removeIllegalChars(description), 400), description)

internal fun jsonObject(json: String): Map<String, Any?> {
    val parsed = runCatching { objectMapper.readValue(json, Any::class.java) }.getOrNull()
    val members = parsed as? Map<*, *> ?: invalidClientMetadata("client metadata must be a JSON object")
    return members.entries.associate { it.key.toString() to it.value }
}

/** Keeps the metadata the server understands and checks its types. Unknown members are dropped, as RFC 7591 requires. */
internal fun knownClientMetadata(input: Map<String, Any?>): MutableMap<String, Any> {
    val metadata = mutableMapOf<String, Any>()
    input.forEach { (name, value) ->
        if (value == null) return@forEach
        val valid =
            when {
                name in stringFields || name.substringBefore('#') in humanReadableFields -> value is String
                name in stringArrayFields -> value is List<*> && value.all { it is String }
                name == "jwks" -> value is Map<*, *>
                name == "default_max_age" -> (value is Int || value is Long) && (value as Number).toLong() >= 0
                name == "require_auth_time" -> value is Boolean
                name in unsupportedFields -> invalidClientMetadata("$name is not supported")
                else -> return@forEach
            }
        if (!valid) invalidClientMetadata("$name has the wrong type")
        metadata[name] = value
    }
    metadata.requireValidKeys()
    return metadata
}

private fun Map<String, Any>.requireValidKeys() {
    if ("jwks" in this && "jwks_uri" in this) invalidClientMetadata("jwks and jwks_uri must not both be present")
    this["jwks"]?.let { jwks ->
        val keys = runCatching { JWKSet.parse(objectMapper.writeValueAsString(jwks)) }.getOrNull()?.keys
        if (keys.isNullOrEmpty()) invalidClientMetadata("jwks must be a JWK Set with at least one key")
        if (keys.any { it.isPrivate }) invalidClientMetadata("jwks must not contain private or symmetric keys")
    }
    val signingAlgorithm = this["token_endpoint_auth_signing_alg"] as String?
    if (signingAlgorithm == "none") invalidClientMetadata("token_endpoint_auth_signing_alg must not be none")
}

/** A declared `token_endpoint_auth_signing_alg` must fit one of the [authMethods] that sign a client assertion. */
internal fun requireUsableSigningAlgorithm(
    metadata: Map<String, Any>,
    authMethods: Set<String>,
) {
    val signing = authMethods.filter { it == AuthMethod.PRIVATE_KEY_JWT || it == AuthMethod.CLIENT_SECRET_JWT }
    val usable = signing.flatMap { if (it == AuthMethod.PRIVATE_KEY_JWT) CLIENT_ASSERTION_ALGORITHMS else SECRET_ASSERTION_ALGORITHMS }
    val signingAlgorithm = metadata["token_endpoint_auth_signing_alg"] ?: return
    if (signing.isNotEmpty() && signingAlgorithm !in usable) {
        invalidClientMetadata("token_endpoint_auth_signing_alg cannot be used with ${signing.joinToString(" or ")}")
    }
}

/** Applies the RFC 7591 and OpenID Connect Dynamic Client Registration rules and defaults to a registration request. */
internal fun registrationMetadata(
    input: Map<String, Any?>,
    idTokenSigningAlgorithm: JWSAlgorithm,
    supportedGrants: Set<String> = SUPPORTED_GRANT_TYPES,
): Map<String, Any> {
    val metadata = knownClientMetadata(input)
    metadata.remove("token_endpoint_auth_methods_supported")

    val authMethod = metadata.getOrPut("token_endpoint_auth_method") { AuthMethod.CLIENT_SECRET_BASIC } as String
    if (authMethod !in AuthMethod.all) invalidClientMetadata("unsupported token_endpoint_auth_method: $authMethod")

    val grantTypes = metadata.getOrPut("grant_types") { listOf(GrantType.AUTHORIZATION_CODE.value) }.let { metadata.strings("grant_types") }
    val unsupportedGrants = grantTypes - supportedGrants
    if (unsupportedGrants.isNotEmpty()) invalidClientMetadata("unsupported grant_types: ${unsupportedGrants.joinToString(" ")}")

    val codeFlow = GrantType.AUTHORIZATION_CODE.value in grantTypes
    metadata.getOrPut("response_types") { if (codeFlow) listOf("code") else emptyList() }
    val responseTypes = metadata.strings("response_types")
    if (responseTypes.any { it != "code" }) invalidClientMetadata("only the code response_type is supported")
    if (codeFlow != ("code" in responseTypes)) {
        invalidClientMetadata("the authorization_code grant type and the code response type must be registered together")
    }
    if (authMethod == AuthMethod.NONE && GrantType.CLIENT_CREDENTIALS.value in grantTypes) {
        invalidClientMetadata("a public client cannot use the client_credentials grant")
    }
    if (authMethod == AuthMethod.PRIVATE_KEY_JWT && "jwks" !in metadata && "jwks_uri" !in metadata) {
        invalidClientMetadata("private_key_jwt requires jwks or jwks_uri")
    }

    requireUsableSigningAlgorithm(metadata, setOf(authMethod))

    val applicationType = metadata.getOrPut("application_type") { "web" } as String
    if (applicationType !in setOf("web", "native")) invalidClientMetadata("application_type must be web or native")
    if (codeFlow && metadata.strings("redirect_uris").isEmpty()) invalidRedirectUri("redirect_uris is required")
    metadata.strings("redirect_uris").forEach { requireValidRedirectUri(it, applicationType) }

    val subjectType = metadata["subject_type"]
    if (subjectType != null && subjectType != "public") invalidClientMetadata("only the public subject_type is supported")
    val idTokenAlgorithm = metadata.getOrPut("id_token_signed_response_alg") { idTokenSigningAlgorithm.name }
    if (idTokenAlgorithm != idTokenSigningAlgorithm.name) {
        invalidClientMetadata("id_token_signed_response_alg must be ${idTokenSigningAlgorithm.name}")
    }
    listOf("initiate_login_uri", "sector_identifier_uri").forEach { name ->
        val uri = metadata[name] as String? ?: return@forEach
        if (parseUri(uri)?.scheme != "https") invalidClientMetadata("$name must be an https URL")
    }
    return metadata
}

internal fun parseUri(value: String): URI? = runCatching { URI(value) }.getOrNull()

internal fun requireValidRedirectUri(
    value: String,
    applicationType: String = "web",
) {
    val uri = parseUri(value)
    if (uri == null || !uri.isAbsolute) invalidRedirectUri("redirect_uri must be an absolute URI: $value")
    if (uri.rawFragment != null) invalidRedirectUri("redirect_uri must not contain a fragment: $value")
    if (uri.scheme.lowercase() in setOf("javascript", "data", "vbscript")) invalidRedirectUri("redirect_uri scheme is not allowed: $value")
    val scheme = uri.scheme.lowercase()
    if (applicationType == "native" && (scheme == "https" || (scheme == "http" && !isLoopbackHost(uri.host)))) {
        invalidRedirectUri("a native client needs a custom scheme or an http loopback redirect_uri: $value")
    }
}
