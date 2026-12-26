package no.nav.security.mock.oauth2.grant

import com.nimbusds.oauth2.sdk.Scope
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import no.nav.security.mock.oauth2.OAuth2Exception
import org.junit.jupiter.api.Test
import java.time.Duration
import java.time.Instant

internal class DeviceAuthorizationManagerTest {
    private var now = Instant.parse("2020-01-01T00:00:00Z")

    private var realTime = now

    private fun manager(
        interval: Duration = Duration.ofSeconds(5),
        limit: Int = 10,
    ) = DeviceAuthorizationManager(Duration.ofSeconds(60), interval, { now }, limit) { realTime }

    private fun DeviceAuthorizationManager.authorize() = authorize("issuer", "client", Scope())

    private fun DeviceAuthorizationManager.pollError(authorization: DeviceAuthorization) =
        shouldThrow<OAuth2Exception> { poll(authorization.deviceCode, "issuer", "client") }.errorObject?.code

    @Test
    fun `an expired code should be kept for one more lifetime and then forgotten`() {
        val manager = manager()
        val authorization = manager.authorize()

        now = now.plusSeconds(119)
        manager.authorize()
        manager.pollError(authorization) shouldBe "expired_token"

        now = now.plusSeconds(1)
        manager.authorize()
        manager.pollError(authorization) shouldBe "invalid_grant"
    }

    @Test
    fun `the oldest authorization should be dropped beyond the limit`() {
        val manager = manager(limit = 1)
        val oldest = manager.authorize()
        val newest = manager.authorize()

        manager.awaitingDecision("issuer", oldest.userCode).shouldBeNull()
        manager.awaitingDecision("issuer", newest.userCode).shouldNotBeNull()
        manager.pollError(oldest) shouldBe "invalid_grant"
    }

    @Test
    fun `a client that waits the interval should not slow down while the clock stands still`() {
        val manager = manager()
        val authorization = manager.authorize()

        manager.pollError(authorization) shouldBe "authorization_pending"
        realTime = realTime.plusSeconds(5)
        manager.pollError(authorization) shouldBe "authorization_pending"
        realTime = realTime.plusSeconds(4)
        manager.pollError(authorization) shouldBe "slow_down"
    }

    @Test
    fun `an interval of zero should never ask to slow down`() {
        val manager = manager(interval = Duration.ZERO)
        val authorization = manager.authorize()

        repeat(3) { manager.pollError(authorization) shouldBe "authorization_pending" }
    }
}
