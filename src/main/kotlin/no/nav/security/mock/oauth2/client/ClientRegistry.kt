package no.nav.security.mock.oauth2.client

import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.invalidClient
import java.net.URI
import java.util.concurrent.ConcurrentHashMap

private data class ClientKey(
    val issuerId: String,
    val clientId: String,
)

/**
 * The clients of each issuer whose metadata the server knows: registered ones and, when enabled, those identified by a
 * metadata document URL. Every other `client_id` is unknown and keeps being accepted as before.
 */
internal class ClientRegistry(
    private val config: OAuth2Config,
) {
    val enabled = config.dynamicClientRegistration || config.clientIdMetadataDocument
    val fetcher = MetadataFetcher(config.clientMetadataAllowLoopback)
    val grantTypes = supportedGrantTypes(config.deviceAuthorizationGrant)
    private val metadataDocuments = ClientIdMetadataDocumentResolver(fetcher, grantTypes)
    private val registered = ConcurrentHashMap<ClientKey, Client>()
    private val deleted = ConcurrentHashMap.newKeySet<ClientKey>()

    fun find(
        issuerId: String,
        clientId: String,
        issuer: String,
    ): Client? {
        if (!enabled) return null
        val key = ClientKey(issuerId, clientId)
        if (key in deleted) invalidClient("the client has been deleted")
        return registered[key] ?: clientId.takeIf { isMetadataDocumentUrl(it) }?.let { metadataDocuments.resolve(it, issuer) }
    }

    /** Whether an error response may be sent to [redirectUri]. */
    fun mayRedirectTo(
        issuerId: String,
        clientId: String,
        issuer: String,
        redirectUri: URI,
    ): Boolean {
        val client = runCatching { find(issuerId, clientId, issuer) }.getOrElse { return false }
        return client?.allowsRedirectUri(redirectUri) ?: true
    }

    fun registeredClient(
        issuerId: String,
        clientId: String,
    ): Client? = registered[ClientKey(issuerId, clientId)]

    fun save(
        issuerId: String,
        client: Client,
    ) {
        registered[ClientKey(issuerId, client.id)] = client
    }

    fun delete(
        issuerId: String,
        clientId: String,
    ) {
        val key = ClientKey(issuerId, clientId)
        deleted.add(key)
        registered.remove(key)
    }

    // an http URL is resolved too, so that it is refused rather than accepted as an unknown client
    private fun isMetadataDocumentUrl(clientId: String) = config.clientIdMetadataDocument && (clientId.startsWith("https://") || clientId.startsWith("http://"))
}
