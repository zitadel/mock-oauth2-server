package no.nav.security.mock.oauth2.clientauth

import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

private val PURGE_INTERVAL: Duration = Duration.ofMinutes(1)

/** The `jti` values of client assertions that have been used, kept until the assertion can no longer be accepted. */
internal class UsedJwtIds(
    private val now: () -> Instant,
) {
    private val usedIds = ConcurrentHashMap<UsedId, Instant>()

    @Volatile
    private var lastPurge: Instant = Instant.MIN

    /** Returns false if the client has already used [jwtId] at [issuer]. */
    fun add(
        issuer: String,
        clientId: String,
        jwtId: String,
        expiry: Instant,
    ): Boolean {
        val time = now()
        if (Duration.between(lastPurge, time) >= PURGE_INTERVAL) {
            lastPurge = time
            usedIds.values.removeIf { it.isBefore(time) }
        }
        // an expired assertion is still accepted within the clock skew, so its jti has to be kept that long too
        val keepUntil = expiry.plusSeconds(DefaultJWTClaimsVerifier.DEFAULT_MAX_CLOCK_SKEW_SECONDS.toLong())
        return usedIds.putIfAbsent(UsedId(issuer, clientId, jwtId), keepUntil) == null
    }

    private data class UsedId(
        val issuer: String,
        val clientId: String,
        val jwtId: String,
    )
}
