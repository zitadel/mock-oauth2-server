package no.nav.security.mock.oauth2.client

import com.nimbusds.oauth2.sdk.ErrorObject
import com.nimbusds.oauth2.sdk.GrantType
import com.nimbusds.oauth2.sdk.OAuth2Error
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.invalidClient
import java.io.IOException

private const val MAX_DOCUMENT_BYTES = 5 * 1024

/** Resolves clients identified by a URL, as in draft-ietf-oauth-client-id-metadata-document-03. */
internal class ClientIdMetadataDocumentResolver(
    private val fetcher: MetadataFetcher,
    private val supportedGrants: Set<String> = SUPPORTED_GRANT_TYPES,
) {
    fun resolve(
        clientId: String,
        issuer: String,
    ): Client =
        try {
            requireClientIdentifierUrl(clientId)
            if (clientId == issuer) throw UnusableDocument("the client_id is the issuer identifier")
            client(clientId, jsonObject(fetcher.fetch(clientId, MAX_DOCUMENT_BYTES)))
        } catch (e: UnusableDocument) {
            invalidClient(ErrorObject.removeIllegalChars("invalid client metadata document: ${e.message}"))
        } catch (e: OAuth2Exception) {
            invalidClient("invalid client metadata document: ${e.errorObject?.description}")
        } catch (e: IOException) {
            val message = "the client metadata document could not be fetched"
            throw OAuth2Exception(OAuth2Error.TEMPORARILY_UNAVAILABLE.setHTTPStatusCode(503).setDescription(message), "$message: ${e.message}")
        }

    private fun requireClientIdentifierUrl(clientId: String) {
        val uri = parseUri(clientId) ?: throw UnusableDocument("the client_id is not a valid URL")
        val path = uri.path.orEmpty()
        val problem =
            when {
                uri.host == null -> "has no host"
                uri.rawUserInfo != null -> "must not contain userinfo"
                uri.rawFragment != null -> "must not contain a fragment"
                path.isEmpty() || path == "/" -> "must have a path"
                path.split('/').any { it == "." || it == ".." } -> "must not contain dot segments"
                else -> return
            }
        throw UnusableDocument("the client_id URL $problem")
    }

    private fun client(
        clientId: String,
        document: Map<String, Any?>,
    ): Client {
        if (document["client_id"] != clientId) throw UnusableDocument("client_id does not match the URL of the document")
        if ("client_secret" in document || "client_secret_expires_at" in document) {
            throw UnusableDocument("a client metadata document must not contain a client secret")
        }
        val metadata = knownClientMetadata(document)
        val authMethods = authMethods(metadata)
        requireUsableSigningAlgorithm(metadata, authMethods)

        val declaredGrants = metadata.strings("grant_types").ifEmpty { listOf(GrantType.AUTHORIZATION_CODE.value) }
        val grantTypes = declaredGrants.filter { it in supportedGrants }
        if (grantTypes.isEmpty()) throw UnusableDocument("none of the grant_types is supported")
        metadata["grant_types"] = grantTypes
        if (GrantType.AUTHORIZATION_CODE.value in grantTypes) {
            if ("response_types" in metadata && "code" !in metadata.strings("response_types")) {
                throw UnusableDocument("none of the response_types is supported")
            }
            if (metadata.strings("redirect_uris").isEmpty()) throw UnusableDocument("redirect_uris is required")
        }
        metadata.strings("redirect_uris").forEach { requireValidRedirectUri(it) }
        return Client(clientId, metadata, authMethods, fromMetadataDocument = true)
    }

    private fun authMethods(metadata: Map<String, Any>): Set<String> {
        val single = metadata["token_endpoint_auth_method"] as String?
        val offered = metadata.strings("token_endpoint_auth_methods_supported")
        if ((offered + listOfNotNull(single)).any { it in AuthMethod.secretBased }) {
            throw UnusableDocument("authentication methods based on a shared secret are not allowed")
        }
        if (single != null && offered.isNotEmpty() && single !in offered) {
            throw UnusableDocument("token_endpoint_auth_method is not one of token_endpoint_auth_methods_supported")
        }
        val declared = offered.ifEmpty { listOf(single ?: AuthMethod.NONE) }
        val supported = declared.filter { it in AuthMethod.keyBased }.toSet()
        if (supported.isEmpty()) throw UnusableDocument("none of the authentication methods is supported")
        if (AuthMethod.PRIVATE_KEY_JWT in supported && "jwks" !in metadata && "jwks_uri" !in metadata) {
            throw UnusableDocument("private_key_jwt requires jwks or jwks_uri")
        }
        return supported
    }
}
