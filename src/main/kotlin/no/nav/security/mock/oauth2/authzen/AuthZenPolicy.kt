package no.nav.security.mock.oauth2.authzen

import com.fasterxml.jackson.annotation.JsonInclude
import java.math.BigDecimal

@JsonInclude(JsonInclude.Include.NON_NULL)
internal data class Decision(
    val decision: Boolean,
    val context: Map<String, Any>? = null,
)

internal class AuthZenPolicy(
    private val config: AuthZenConfig,
) {
    fun evaluate(request: Map<*, *>): Decision {
        val rule = config.rules.firstOrNull { it.matches(request) } ?: return Decision(config.defaultDecision)
        return Decision(rule.decision, rule.responseContext)
    }

    private fun AuthZenRule.matches(request: Map<*, *>): Boolean =
        listOf("subject" to subject, "action" to action, "resource" to resource, "context" to context)
            .all { (name, expected) -> expected == null || matches(expected, request[name]) }

    private fun matches(
        expected: Any?,
        actual: Any?,
    ): Boolean =
        when (expected) {
            is Map<*, *> -> actual is Map<*, *> && expected.all { (name, value) -> name in actual && matches(value, actual[name]) }
            is String -> actual is String && matchesText(expected, actual)
            is Number -> actual is Number && BigDecimal(expected.toString()).compareTo(BigDecimal(actual.toString())) == 0
            else -> expected == actual
        }

    private fun matchesText(
        pattern: String,
        value: String,
    ): Boolean = pattern == "*" || pattern == value || runCatching { pattern.toRegex().matches(value) }.getOrDefault(false)
}
