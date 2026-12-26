package no.nav.security.mock.oauth2.authzen

import com.fasterxml.jackson.annotation.JsonProperty
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import no.nav.security.mock.oauth2.http.OAuth2HttpResponse
import no.nav.security.mock.oauth2.http.ResponseInterceptor
import no.nav.security.mock.oauth2.http.Route
import no.nav.security.mock.oauth2.http.json
import no.nav.security.mock.oauth2.http.notFound
import no.nav.security.mock.oauth2.http.objectMapper
import no.nav.security.mock.oauth2.http.withHeader
import okhttp3.Headers
import okhttp3.HttpUrl

private val log = KotlinLogging.logger { }

private const val WELL_KNOWN = "/.well-known/authzen-configuration"
private const val EVALUATION = "/access/v1/evaluation"
private const val EVALUATIONS = "/access/v1/evaluations"
private const val REQUEST_ID = "X-Request-ID"

private val entityFields = mapOf("subject" to listOf("type", "id"), "action" to listOf("name"), "resource" to listOf("type", "id"))
private val requestFields = entityFields.keys + "context"

internal data class PolicyDecisionPointMetadata(
    @JsonProperty("policy_decision_point")
    val policyDecisionPoint: String,
    @JsonProperty("access_evaluation_endpoint")
    val accessEvaluationEndpoint: String,
    @JsonProperty("access_evaluations_endpoint")
    val accessEvaluationsEndpoint: String,
)

private class BadRequest(
    message: String,
) : RuntimeException(message)

private fun badRequest(message: String): Nothing = throw BadRequest(message)

/** Echoes the request identifier of a request to an AuthZEN endpoint, as section 10.1.3 requires. */
internal class AuthZenRequestIdInterceptor : ResponseInterceptor {
    override fun intercept(
        request: OAuth2HttpRequest,
        response: OAuth2HttpResponse,
    ): OAuth2HttpResponse {
        val requestId = request.headers[REQUEST_ID] ?: return response
        val path = request.url.encodedPath
        if (!path.endsWith(EVALUATION) && !path.endsWith(EVALUATIONS)) return response
        return response.withHeader(REQUEST_ID, requestId)
    }
}

/** The Access Evaluation and Access Evaluations APIs of AuthZEN Authorization API 1.0, answering from fixed rules. */
internal fun Route.Builder.authZen(config: AuthZenConfig) {
    val policy = AuthZenPolicy(config)

    // the well-known string goes between the host and the path of the policy decision point identifier (section 9.2)
    get(WELL_KNOWN) { if (it.url.pathSegments.size == 2) metadata(it.url, emptyList()) else notFound("no routes found") }
    get("$WELL_KNOWN/*") { metadata(it.url, it.url.pathSegments.drop(2)) }
    post(EVALUATION) { request ->
        answer(request) { body -> policy.evaluate(body.requireEvaluation()) }
    }
    post(EVALUATIONS) { request ->
        answer(request) { body -> policy.evaluateAll(body) }
    }
}

private fun metadata(
    requestUrl: HttpUrl,
    tenant: List<String>,
): OAuth2HttpResponse {
    val identifier =
        requestUrl
            .newBuilder()
            .encodedPath("/")
            .query(null)
            .apply { tenant.forEach { addPathSegment(it) } }
            .build()
            .toString()
            .removeSuffix("/")
    return json(PolicyDecisionPointMetadata(identifier, "$identifier$EVALUATION", "$identifier$EVALUATIONS"))
}

private fun answer(
    request: OAuth2HttpRequest,
    evaluate: (Map<*, *>) -> Any,
): OAuth2HttpResponse =
    try {
        json(evaluate(request.jsonObjectBody()))
    } catch (e: BadRequest) {
        log.info { "${request.method} ${request.url.encodedPath} failed: ${e.message}" }
        OAuth2HttpResponse(headers = Headers.headersOf("Content-Type", "text/plain;charset=UTF-8"), status = 400, body = e.message)
    }

private fun OAuth2HttpRequest.jsonObjectBody(): Map<*, *> {
    val mediaType =
        headers["Content-Type"]
            ?.substringBefore(';')
            ?.trim()
            ?.lowercase()
    if (mediaType != "application/json") badRequest("Content-Type must be application/json")
    return runCatching { objectMapper.readValue(body.orEmpty(), Any::class.java) }.getOrNull() as? Map<*, *>
        ?: badRequest("the request body must be a JSON object")
}

private fun AuthZenPolicy.evaluateAll(body: Map<*, *>): Any {
    val evaluations = body["evaluations"]
    if (evaluations != null && evaluations !is List<*>) badRequest("evaluations must be an array")
    if (evaluations == null || (evaluations as List<*>).isEmpty()) return evaluate(body.requireEvaluation())

    val stopOn = body.stopOnDecision()
    val defaults = body.filterKeys { it in requestFields }
    val requests = evaluations.mapIndexed { index, item -> item as? Map<*, *> ?: badRequest("evaluations[$index] must be an object") }
    val decisions = mutableListOf<Decision>()
    for ((index, request) in requests.withIndex()) {
        val decision = evaluateItem(defaults + request, "evaluations[$index].")
        decisions.add(decision)
        if (decision.decision == stopOn) break
    }
    return mapOf("evaluations" to decisions)
}

// section 7.2.1: an error in one evaluation denies that one and is reported in its context, not at the transport level
private fun AuthZenPolicy.evaluateItem(
    request: Map<*, *>,
    prefix: String,
): Decision =
    try {
        evaluate(request.requireEvaluation(prefix))
    } catch (e: BadRequest) {
        Decision(false, mapOf("error" to mapOf("status" to 400, "message" to e.message.orEmpty())))
    }

/** The decision that ends the evaluation of the remaining requests, if any. */
private fun Map<*, *>.stopOnDecision(): Boolean? {
    val options = this["options"] ?: return null
    if (options !is Map<*, *>) badRequest("options must be an object")
    return when (options["evaluations_semantic"]) {
        null, "execute_all" -> null
        "deny_on_first_deny" -> false
        "permit_on_first_permit" -> true
        else -> badRequest("unsupported evaluations_semantic")
    }
}

private fun Map<*, *>.requireEvaluation(prefix: String = ""): Map<*, *> {
    entityFields.forEach { (name, required) ->
        val entity = this[name] as? Map<*, *> ?: badRequest("$prefix$name is required and must be an object")
        required.forEach {
            if (entity[it] !is String) badRequest("$prefix$name.$it is required and must be a string")
        }
        if (entity["properties"].let { it != null && it !is Map<*, *> }) badRequest("$prefix$name.properties must be an object")
    }
    if (this["context"].let { it != null && it !is Map<*, *> }) badRequest("${prefix}context must be an object")
    return this
}
