package no.nav.security.mock.oauth2.grant

import com.nimbusds.oauth2.sdk.ErrorObject
import com.nimbusds.oauth2.sdk.OAuth2Error
import com.nimbusds.oauth2.sdk.Scope
import com.nimbusds.oauth2.sdk.device.DeviceAuthorizationGrantError
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.login.Login
import java.net.URI
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.util.UUID

internal sealed interface DeviceDecision {
    data class Approved(
        val login: Login?,
    ) : DeviceDecision

    data object Denied : DeviceDecision
}

internal data class DeviceAuthorization(
    val deviceCode: String,
    val userCode: String,
    val issuerId: String,
    val clientId: String,
    val scope: Scope,
    val expiresAt: Instant,
    val interval: Duration,
    val lastPolledAt: Instant? = null,
    val lastPolledInRealTimeAt: Instant? = null,
    val decision: DeviceDecision? = null,
    val resources: List<URI> = emptyList(),
)

/** Keeps the pending device authorizations of RFC 8628. */
internal class DeviceAuthorizationManager(
    private val lifetime: Duration,
    private val pollingInterval: Duration,
    private val now: () -> Instant,
    private val limit: Int = MAX_AUTHORIZATIONS,
    private val realTime: () -> Instant = Instant::now,
) {
    private val oldestFirst = LinkedHashMap<String, DeviceAuthorization>()
    private val random = SecureRandom()

    fun authorize(
        issuerId: String,
        clientId: String,
        scope: Scope,
        resources: List<URI> = emptyList(),
    ): DeviceAuthorization =
        synchronized(oldestFirst) {
            val at = now()
            // expired codes are kept for another lifetime, so that polling them still returns expired_token
            oldestFirst.values.removeIf { at >= it.expiresAt + lifetime }
            val authorization =
                DeviceAuthorization(
                    deviceCode = UUID.randomUUID().toString(),
                    userCode = unusedUserCode(),
                    issuerId = issuerId,
                    clientId = clientId,
                    scope = scope,
                    expiresAt = at + lifetime,
                    interval = pollingInterval,
                    resources = resources,
                )
            oldestFirst[authorization.deviceCode] = authorization
            if (oldestFirst.size > limit) {
                oldestFirst.remove(oldestFirst.keys.first())
            }
            authorization
        }

    /** Returns the authorization the user can still approve or deny, however the user typed the code. */
    fun awaitingDecision(
        issuerId: String,
        userCode: String,
    ): DeviceAuthorization? =
        synchronized(oldestFirst) {
            val normalized = normalize(userCode)
            val at = now()
            oldestFirst.values.firstOrNull {
                it.userCode == normalized && it.issuerId == issuerId && it.decision == null && at < it.expiresAt
            }
        }

    fun decide(
        issuerId: String,
        userCode: String,
        decision: DeviceDecision,
    ): Boolean =
        synchronized(oldestFirst) {
            val authorization = awaitingDecision(issuerId, userCode) ?: return false
            oldestFirst[authorization.deviceCode] = authorization.copy(decision = decision)
            true
        }

    /** Handles one token request for [deviceCode], and consumes the code if the user approved it. */
    fun poll(
        deviceCode: String,
        issuerId: String,
        clientId: String,
    ): Pair<DeviceAuthorization, DeviceDecision.Approved> =
        synchronized(oldestFirst) {
            val authorization =
                oldestFirst[deviceCode]?.takeIf { it.issuerId == issuerId && it.clientId == clientId }
                    ?: refuse(OAuth2Error.INVALID_GRANT, "unknown or already-used device_code")
            val at = now()
            if (at >= authorization.expiresAt) {
                refuse(DeviceAuthorizationGrantError.EXPIRED_TOKEN, "the device_code has expired")
            }
            when (val decision = authorization.decision) {
                is DeviceDecision.Approved -> {
                    oldestFirst.remove(deviceCode)
                    authorization to decision
                }

                DeviceDecision.Denied -> {
                    refuse(OAuth2Error.ACCESS_DENIED.setHTTPStatusCode(400), "the user denied the authorization request")
                }

                null -> {
                    pending(authorization, at)
                }
            }
        }

    private fun pending(
        authorization: DeviceAuthorization,
        at: Instant,
    ): Nothing {
        val realAt = realTime()
        val tooSoon = authorization.timeSinceLastPoll(at, realAt)?.let { it < authorization.interval } ?: false
        val interval = if (tooSoon) authorization.interval + SLOW_DOWN_INCREMENT else authorization.interval
        oldestFirst[authorization.deviceCode] = authorization.copy(interval = interval, lastPolledAt = at, lastPolledInRealTimeAt = realAt)
        if (tooSoon) {
            refuse(DeviceAuthorizationGrantError.SLOW_DOWN, "polling too often, wait ${interval.seconds} seconds between requests")
        }
        refuse(DeviceAuthorizationGrantError.AUTHORIZATION_PENDING, "the user has not yet approved the request")
    }

    // a clock fixed with systemTime never advances, so a client that waits its interval would still be told to slow down
    private fun DeviceAuthorization.timeSinceLastPoll(
        at: Instant,
        realAt: Instant,
    ): Duration? {
        if (lastPolledAt == null) return null
        return Duration.between(lastPolledAt, at).takeUnless { it.isZero } ?: Duration.between(lastPolledInRealTimeAt, realAt)
    }

    private fun refuse(
        error: ErrorObject,
        description: String,
    ): Nothing = throw OAuth2Exception(error.setDescription(description), description)

    private fun unusedUserCode(): String {
        while (true) {
            val userCode = format((1..USER_CODE_LENGTH).map { USER_CODE_CHARACTERS[random.nextInt(USER_CODE_CHARACTERS.length)] }.joinToString(""))
            if (oldestFirst.values.none { it.userCode == userCode }) {
                return userCode
            }
        }
    }

    // RFC 8628 section 6.1: ignore case and any character outside the user code character set
    private fun normalize(userCode: String): String = format(userCode.uppercase().filter { it in USER_CODE_CHARACTERS })

    private fun format(characters: String): String = characters.chunked(USER_CODE_LENGTH / 2).joinToString("-")

    private companion object {
        const val USER_CODE_CHARACTERS = "BCDFGHJKLMNPQRSTVWXZ"
        const val USER_CODE_LENGTH = 8
        const val MAX_AUTHORIZATIONS = 10_000
        val SLOW_DOWN_INCREMENT: Duration = Duration.ofSeconds(5)
    }
}
