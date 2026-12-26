package no.nav.security.mock.oauth2.authzen

import com.fasterxml.jackson.annotation.JsonInclude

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
        matches(subject, request["subject"]) &&
            matches(action, request["action"]) &&
            matches(resource, request["resource"]) &&
            matches(context, request["context"])

    private fun matches(
        expected: Any?,
        actual: Any?,
    ): Boolean =
        when (expected) {
            null -> true
            is Map<*, *> -> actual is Map<*, *> && expected.all { (name, value) -> matches(value, actual[name]) }
            is String -> actual is String && matchesText(expected, actual)
            else -> expected == actual
        }

    private fun matchesText(
        pattern: String,
        value: String,
    ): Boolean = pattern == "*" || pattern == value || runCatching { pattern.toRegex().matches(value) }.getOrDefault(false)
}
