package no.nav.security.mock.oauth2.e2e

import io.kotest.assertions.asClue
import io.kotest.matchers.shouldBe
import no.nav.security.mock.oauth2.MockOAuth2Server
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.authzen.AuthZenConfig
import no.nav.security.mock.oauth2.authzen.AuthZenRule
import no.nav.security.mock.oauth2.testutils.client
import no.nav.security.mock.oauth2.testutils.get
import no.nav.security.mock.oauth2.testutils.parse
import no.nav.security.mock.oauth2.withMockOAuth2Server
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.junit.jupiter.params.provider.ValueSource

private const val ALICE = """"subject":{"type":"user","id":"alice"}"""
private const val READ = """"action":{"name":"can_read"}"""

private fun document(id: String) = """"resource":{"type":"document","id":"$id"}"""

private fun evaluations(
    semantic: String,
    vararg ids: String,
) = """{$ALICE,$READ,"options":{"evaluations_semantic":"$semantic"},"evaluations":[${ids.joinToString(",") { "{${document(it)}}" }}]}"""

class AuthZenIntegrationTest {
    private val client = client()
    private val config =
        OAuth2Config(
            authzen =
                AuthZenConfig(
                    rules =
                        listOf(
                            AuthZenRule(decision = false, resource = mapOf("id" to "secret"), responseContext = mapOf("reason" to "classified")),
                            AuthZenRule(decision = true, context = mapOf("emergency" to true)),
                            AuthZenRule(
                                decision = true,
                                subject = mapOf("id" to "alice"),
                                action = mapOf("name" to "can_read|can_list"),
                                resource = mapOf("type" to "*"),
                            ),
                            AuthZenRule(decision = true, subject = mapOf("properties" to mapOf("role" to "admin"))),
                        ),
                ),
        )

    @ParameterizedTest
    @CsvSource(
        delimiter = ';',
        textBlock = """
        {"subject":{"type":"user","id":"alice"},"action":{"name":"can_read"},"resource":{"type":"document","id":"1"}}; true
        {"subject":{"type":"user","id":"alice"},"action":{"name":"can_write"},"resource":{"type":"document","id":"1"}}; false
        {"subject":{"type":"user","id":"bob"},"action":{"name":"can_read"},"resource":{"type":"document","id":"1"}}; false
        {"subject":{"type":"user","id":"bob","properties":{"role":"admin"}},"action":{"name":"x"},"resource":{"type":"y","id":"1"}}; true
        {"subject":{"type":"user","id":"bob"},"action":{"name":"x"},"resource":{"type":"y","id":"1"},"context":{"emergency":true}}; true""",
    )
    fun `an evaluation should be decided by the first matching rule`(
        body: String,
        decision: Boolean,
    ) {
        withMockOAuth2Server(config) {
            val response = evaluate(body)

            response.code shouldBe 200
            response.parse<Map<String, Any>>() shouldBe mapOf("decision" to decision)
        }
    }

    @Test
    fun `an evaluation should return the context of the rule and echo the request id`() {
        withMockOAuth2Server(config) {
            val response = evaluate("""{$ALICE,$READ,${document("secret")}}""", requestId = "abc")

            response.headers["X-Request-ID"] shouldBe "abc"
            response.parse<Map<String, Any>>() shouldBe mapOf("decision" to false, "context" to mapOf("reason" to "classified"))
        }
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            "not json",
            "[]",
            "{}",
            """{"subject":{"type":"user"},"action":{"name":"a"},"resource":{"type":"d","id":"1"}}""",
            """{"subject":{"type":"user","id":1},"action":{"name":"a"},"resource":{"type":"d","id":"1"}}""",
            """{"subject":{"type":"user","id":"a"},"action":{},"resource":{"type":"d","id":"1"}}""",
            """{"subject":{"type":"user","id":"a"},"action":{"name":"a"}}""",
            """{"subject":{"type":"user","id":"a"},"action":{"name":"a"},"resource":{"type":"d","id":"1"},"context":"x"}""",
        ],
    )
    fun `an invalid evaluation request should be a bad request`(body: String) {
        withMockOAuth2Server(config) {
            listOf("evaluation", "evaluations").forEach { endpoint ->
                evaluate(body, endpoint, requestId = "abc").asClue {
                    it.code shouldBe 400
                    it.headers["X-Request-ID"] shouldBe "abc"
                }
            }
        }
    }

    @Test
    fun `an evaluation request should be json`() {
        withMockOAuth2Server(config) {
            evaluate("""{$ALICE,$READ,${document("1")}}""", contentType = "text/plain").code shouldBe 400
        }
    }

    @ParameterizedTest
    @CsvSource(
        "execute_all, 'true,false,true'",
        "deny_on_first_deny, 'true,false'",
        "permit_on_first_permit, 'true'",
    )
    fun `evaluations should follow the requested semantic`(
        semantic: String,
        decisions: String,
    ) {
        withMockOAuth2Server(config) {
            val body = evaluate(evaluations(semantic, "1", "secret", "2"), "evaluations").parse<Map<String, List<Map<String, Any>>>>()

            body.getValue("evaluations").map { it["decision"] } shouldBe decisions.split(",").map { it.toBoolean() }
        }
    }

    @Test
    fun `a member of an evaluation should override the default`() {
        withMockOAuth2Server(config) {
            val request = """{$ALICE,$READ,${document("1")},"evaluations":[{},{"action":{"name":"can_write"}}]}"""

            val body = evaluate(request, "evaluations").parse<Map<String, Any>>()

            body shouldBe mapOf("evaluations" to listOf(mapOf("decision" to true), mapOf("decision" to false)))
        }
    }

    @Test
    fun `evaluations without an evaluations array should answer like a single evaluation`() {
        withMockOAuth2Server(config) {
            val body = evaluate("""{$ALICE,$READ,${document("1")},"evaluations":[]}""", "evaluations").parse<Map<String, Any>>()

            body shouldBe mapOf("decision" to true)
        }
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            """{"evaluations":{}}""",
            """{"evaluations":[1]}""",
        ],
    )
    fun `an invalid evaluations request should be a bad request`(body: String) {
        withMockOAuth2Server(config) {
            evaluate(body, "evaluations").code shouldBe 400
        }
    }

    @Test
    fun `an invalid evaluation should be denied with its error without failing the others`() {
        withMockOAuth2Server(config) {
            val response = evaluate("""{$ALICE,$READ,"evaluations":[{},{${document("1")}}]}""", "evaluations")

            response.code shouldBe 200
            response.parse<Map<String, Any>>() shouldBe
                mapOf(
                    "evaluations" to
                        listOf(
                            mapOf(
                                "decision" to false,
                                "context" to
                                    mapOf("error" to mapOf("status" to 400, "message" to "evaluations[0].resource is required and must be an object")),
                            ),
                            mapOf("decision" to true),
                        ),
                )
        }
    }

    @Test
    fun `an unknown evaluations semantic should be a bad request`() {
        withMockOAuth2Server(config) {
            evaluate(evaluations("first", "1"), "evaluations").code shouldBe 400
        }
    }

    @Test
    fun `the metadata should identify the decision point of the path it was asked for`() {
        withMockOAuth2Server(config) {
            listOf("" to "", "/default" to "default").forEach { (suffix, tenant) ->
                val identifier = url(tenant).toString().removeSuffix("/")

                client.get(url("/.well-known/authzen-configuration$suffix")).parse<Map<String, Any>>() shouldBe
                    mapOf(
                        "policy_decision_point" to identifier,
                        "access_evaluation_endpoint" to "$identifier/access/v1/evaluation",
                        "access_evaluations_endpoint" to "$identifier/access/v1/evaluations",
                    )
            }
            client.get(url("/default/.well-known/authzen-configuration")).code shouldBe 404
        }
    }

    @Test
    fun `the endpoints advertised by the root metadata should answer`() {
        withMockOAuth2Server(config) {
            val request =
                Request
                    .Builder()
                    .url(url("/access/v1/evaluation"))
                    .post("""{$ALICE,$READ,${document("1")}}""".toRequestBody("application/json".toMediaType()))
                    .build()

            client.newCall(request).execute().parse<Map<String, Any>>() shouldBe mapOf("decision" to true)
        }
    }

    @Test
    fun `the request id should not be echoed when authzen is off`() {
        withMockOAuth2Server {
            val preflight =
                Request
                    .Builder()
                    .url(url("/default/access/v1/evaluation"))
                    .method("OPTIONS", null)
                    .header("X-Request-ID", "abc")
                    .build()

            client.newCall(preflight).execute().headers["X-Request-ID"] shouldBe null
        }
    }

    @Test
    fun `the endpoints should be off by default`() {
        withMockOAuth2Server {
            client.get(url("/.well-known/authzen-configuration")).code shouldBe 404
            evaluate("""{$ALICE,$READ,${document("1")}}""").code shouldBe 404
        }
    }

    private fun MockOAuth2Server.evaluate(
        body: String,
        endpoint: String = "evaluation",
        contentType: String = "application/json",
        requestId: String? = null,
    ): Response {
        val request =
            Request
                .Builder()
                .url(url("/default/access/v1/$endpoint"))
                .post(body.toByteArray().toRequestBody(contentType.toMediaType()))
                .apply { requestId?.let { header("X-Request-ID", it) } }
                .build()
        return client.newCall(request).execute()
    }
}
