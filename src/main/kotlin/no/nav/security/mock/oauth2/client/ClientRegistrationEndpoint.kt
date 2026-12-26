package no.nav.security.mock.oauth2.client

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.oauth2.sdk.ErrorObject
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.grant.RefreshTokenManager
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import no.nav.security.mock.oauth2.http.OAuth2HttpResponse
import no.nav.security.mock.oauth2.http.Route
import no.nav.security.mock.oauth2.http.authorizationCredentials
import no.nav.security.mock.oauth2.http.json
import no.nav.security.mock.oauth2.http.withNoStore
import okhttp3.HttpUrl
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import java.util.UUID

private const val REGISTER = "register"

internal fun HttpUrl.toRegistrationEndpointUrl(issuerUrl: HttpUrl): HttpUrl = issuerUrl.newBuilder().addPathSegment(REGISTER).build()

/** RFC 7591 dynamic client registration and the RFC 7592 client configuration endpoint. */
internal class ClientRegistrationEndpoint(
    private val registry: ClientRegistry,
    private val refreshTokenManager: RefreshTokenManager,
    private val idTokenSigningAlgorithm: () -> JWSAlgorithm,
) {
    private val random = SecureRandom()

    fun routes(builder: Route.Builder) {
        builder.post("/*/$REGISTER") { register(it) }
        builder.get("/*/$REGISTER/*") { read(it) }
        builder.put("/*/$REGISTER/*") { update(it) }
        builder.delete("/*/$REGISTER/*") { delete(it) }
    }

    private fun register(request: OAuth2HttpRequest): OAuth2HttpResponse {
        val metadata = registrationMetadata(request.jsonBody(), idTokenSigningAlgorithm(), registry.grantTypes)
        val issuedAt = Instant.now()
        val client =
            client(UUID.randomUUID().toString(), metadata, secret = null)
                .copy(registrationAccessToken = randomValue(), issuedAt = issuedAt)
        val issuerSegments = request.url.pathSegments.dropLast(1)
        registry.save(issuerSegments.joinToString("/"), client)
        return clientInformation(client, request.url.withPathSegments(issuerSegments + REGISTER + client.id)).copy(status = 201)
    }

    private fun read(request: OAuth2HttpRequest): OAuth2HttpResponse {
        val (_, client) = authorizedClient(request)
        return clientInformation(client, request.url.withPathSegments(request.url.pathSegments))
    }

    private fun update(request: OAuth2HttpRequest): OAuth2HttpResponse {
        val (issuerId, current) = authorizedClient(request)
        val body = request.jsonBody()
        if (body["client_id"] != current.id) invalidClientMetadata("client_id must be the identifier of this client")
        val forbidden = listOf("registration_access_token", "registration_client_uri", "client_secret_expires_at", "client_id_issued_at")
        forbidden.firstOrNull { it in body }?.let { invalidClientMetadata("$it must not be sent in an update") }
        if ("client_secret" in body && body["client_secret"] != current.secret) {
            invalidClientMetadata("client_secret does not match")
        }
        val metadata = registrationMetadata(body, idTokenSigningAlgorithm(), registry.grantTypes)
        val updated =
            client(current.id, metadata, current.secret)
                .copy(registrationAccessToken = current.registrationAccessToken, issuedAt = current.issuedAt)
        registry.save(issuerId, updated)
        return clientInformation(updated, request.url.withPathSegments(request.url.pathSegments))
    }

    private fun delete(request: OAuth2HttpRequest): OAuth2HttpResponse {
        val (issuerId, client) = authorizedClient(request)
        registry.delete(issuerId, client.id)
        refreshTokenManager.revokeClient(client.id, issuerId)
        return OAuth2HttpResponse(status = 204).withNoStore()
    }

    private fun client(
        id: String,
        metadata: Map<String, Any>,
        secret: String?,
    ): Client {
        val authMethod = metadata.getValue("token_endpoint_auth_method") as String
        val newSecret = if (authMethod in AuthMethod.secretBased) secret ?: randomValue() else null
        return Client(id, metadata, setOf(authMethod), secret = newSecret)
    }

    private fun authorizedClient(request: OAuth2HttpRequest): Pair<String, Client> {
        val segments = request.url.pathSegments
        val issuerId = segments.dropLast(2).joinToString("/")
        val client = registry.registeredClient(issuerId, segments.last())
        val expected = client?.registrationAccessToken
        val presented = request.headers.authorizationCredentials("Bearer")
        if (expected == null || presented == null || !MessageDigest.isEqual(expected.toByteArray(), presented.toByteArray())) {
            val message = "invalid registration access token"
            throw OAuth2Exception(ErrorObject("invalid_token", message, 401), message)
        }
        return issuerId to client
    }

    private fun OAuth2HttpRequest.jsonBody(): Map<String, Any?> {
        val mediaType =
            headers["Content-Type"]
                ?.substringBefore(';')
                ?.trim()
                ?.lowercase()
        if (mediaType != "application/json") invalidClientMetadata("the request must be application/json")
        return jsonObject(body.orEmpty())
    }

    private fun clientInformation(
        client: Client,
        configurationUrl: HttpUrl,
    ): OAuth2HttpResponse {
        val information =
            buildMap<String, Any> {
                put("client_id", client.id)
                client.issuedAt?.let { put("client_id_issued_at", it.epochSecond) }
                client.secret?.let {
                    put("client_secret", it)
                    put("client_secret_expires_at", 0)
                }
                client.registrationAccessToken?.let { put("registration_access_token", it) }
                put("registration_client_uri", configurationUrl.toString())
                putAll(client.metadata)
            }
        return json(information).withNoStore()
    }

    private fun HttpUrl.withPathSegments(segments: List<String>): HttpUrl =
        newBuilder()
            .encodedPath("/")
            .query(null)
            .apply { segments.forEach { addPathSegment(it) } }
            .build()

    // 64 bytes, so that a secret is long enough for HS512 client assertions
    private fun randomValue(): String =
        ByteArray(64)
            .also { random.nextBytes(it) }
            .let { Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
}
