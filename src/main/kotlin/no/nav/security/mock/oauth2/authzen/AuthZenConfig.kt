package no.nav.security.mock.oauth2.authzen

/** The fixed rules the AuthZEN endpoints answer from. The first matching rule decides. */
data class AuthZenConfig
    @JvmOverloads
    constructor(
        val rules: List<AuthZenRule> = emptyList(),
        val defaultDecision: Boolean = false,
    )

/**
 * Matches an evaluation request when every member given in [subject], [action], [resource] and [context] is present in
 * the request with a matching value. Text matches exactly, as `*` or as a regular expression.
 */
data class AuthZenRule
    @JvmOverloads
    constructor(
        val decision: Boolean,
        val subject: Map<String, Any>? = null,
        val action: Map<String, Any>? = null,
        val resource: Map<String, Any>? = null,
        val context: Map<String, Any>? = null,
        val responseContext: Map<String, Any>? = null,
    )
