package cn.mewso.sso.oidcbff

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

class OidcBffLoginClientTest {
    @Test
    fun waitsForPendingThenReturnsTheHostSession() = runBlocking {
        var polls = 0
        val client = OidcBffLoginClient(object : OidcBffTransport<String> {
            override suspend fun start() = OidcBffStart("a".repeat(43), "https://sso.example.com/oidc/authorize?state=state", 600)

            override suspend fun poll(ticket: String): OidcBffPoll<String> {
                polls += 1
                return if (polls == 1) OidcBffPoll.Pending else OidcBffPoll.Completed("local-session")
            }
        }, pollIntervalMillis = 250, maxPollAttempts = 3)

        assertEquals("local-session", client.awaitCompletion(client.start().ticket))
        assertEquals(2, polls)
    }

    @Test
    fun rejectsUnsafeAuthorizationURLBeforeOpeningABrowser() = runBlocking {
        val client = OidcBffLoginClient(object : OidcBffTransport<String> {
            override suspend fun start() = OidcBffStart("a".repeat(43), "http://attacker.example.com/oidc/authorize", 600)
            override suspend fun poll(ticket: String) = OidcBffPoll.Pending
        })

        try {
            client.start()
            fail("unsafe authorization URL must be rejected")
        } catch (_: OidcBffException.InvalidStart) {
        }
    }
}
