package no.nav.security.mock.oauth2.authzen

import io.kotest.matchers.shouldBe
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import tools.jackson.module.kotlin.jacksonObjectMapper

internal class AuthZenPolicyTest {
    @ParameterizedTest
    @CsvSource(
        delimiter = ';',
        textBlock = """
        {"level":100}; {"level":100}; true
        {"level":100}; {"level":100.0}; true
        {"level":100.0}; {"level":100}; true
        {"level":100}; {"level":101}; false
        {"level":100}; {"level":"100"}; false
        {"owner":null}; {"owner":null}; true
        {"owner":null}; {"owner":"alice"}; false
        {"owner":null}; {}; false""",
    )
    fun `a rule should match numbers by value and null only against null`(
        expected: String,
        actual: String,
        matches: Boolean,
    ) {
        val policy = AuthZenPolicy(AuthZenConfig(rules = listOf(AuthZenRule(decision = true, context = parse(expected)))))

        policy.evaluate(mapOf("context" to parse(actual))).decision shouldBe matches
    }

    @Suppress("UNCHECKED_CAST")
    private fun parse(json: String) = jacksonObjectMapper().readValue(json, Map::class.java) as Map<String, Any>
}
