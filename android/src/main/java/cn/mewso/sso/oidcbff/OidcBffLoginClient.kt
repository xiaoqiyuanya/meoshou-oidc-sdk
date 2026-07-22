package cn.mewso.sso.oidcbff

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.browser.customtabs.CustomTabsIntent
import kotlinx.coroutines.delay
import java.net.URI
import java.util.Locale

data class OidcBffStart(
    val ticket: String,
    val authorizationUrl: String,
    val expiresInSeconds: Long,
)

sealed interface OidcBffPoll<out T> {
    data object Pending : OidcBffPoll<Nothing>
    data class Completed<T>(val value: T) : OidcBffPoll<T>
    data object Expired : OidcBffPoll<Nothing>
    data object Claimed : OidcBffPoll<Nothing>
    data object Failed : OidcBffPoll<Nothing>
}

interface OidcBffTransport<T> {
    suspend fun start(): OidcBffStart
    suspend fun poll(ticket: String): OidcBffPoll<T>
}

sealed class OidcBffException(message: String) : Exception(message) {
    data object InvalidStart : OidcBffException("OIDC login start response is invalid")
    data object Expired : OidcBffException("OIDC login request expired")
    data object Claimed : OidcBffException("OIDC login result was already claimed")
    data object Failed : OidcBffException("OIDC login failed")
    data object TimedOut : OidcBffException("OIDC login timed out")
}

class OidcBffLoginClient<T>(
    private val transport: OidcBffTransport<T>,
    private val pollIntervalMillis: Long = 1_500,
    private val maxPollAttempts: Int = 400,
) {
    init {
        require(pollIntervalMillis in 250..60_000) { "pollIntervalMillis must be between 250 and 60000" }
        require(maxPollAttempts in 1..4_000) { "maxPollAttempts must be between 1 and 4000" }
    }

    suspend fun start(): OidcBffStart {
        val result = transport.start()
        if (result.ticket.length !in 32..128 || result.expiresInSeconds <= 0 || !isSafeAuthorizationUri(result.authorizationUrl)) {
            throw OidcBffException.InvalidStart
        }
        return result
    }

    fun launchAuthorization(context: Context, authorizationUrl: String) {
		OidcBffBrowser.launch(context, authorizationUrl)
    }

    suspend fun awaitCompletion(ticket: String): T {
        if (ticket.length !in 32..128) {
            throw OidcBffException.InvalidStart
        }
        repeat(maxPollAttempts) {
            delay(pollIntervalMillis)
            when (val result = transport.poll(ticket)) {
                OidcBffPoll.Pending -> Unit
                is OidcBffPoll.Completed -> return result.value
                OidcBffPoll.Expired -> throw OidcBffException.Expired
                OidcBffPoll.Claimed -> throw OidcBffException.Claimed
                OidcBffPoll.Failed -> throw OidcBffException.Failed
            }
        }
        throw OidcBffException.TimedOut
    }

    private fun isSafeAuthorizationUri(value: String): Boolean = OidcBffBrowser.isSafeAuthorizationUri(value)
}

object OidcBffBrowser {
    fun launch(context: Context, authorizationUrl: String) {
		if (!isSafeAuthorizationUri(authorizationUrl)) {
			throw OidcBffException.InvalidStart
		}
		val uri = Uri.parse(authorizationUrl)
		try {
			CustomTabsIntent.Builder().setShowTitle(true).build().launchUrl(context, uri)
		} catch (error: ActivityNotFoundException) {
			context.startActivity(Intent(Intent.ACTION_VIEW, uri).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
		}
	}

    internal fun isSafeAuthorizationUri(value: String): Boolean {
        val uri = runCatching { URI(value) }.getOrNull() ?: return false
        val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return false
        val host = uri.host?.lowercase(Locale.ROOT) ?: return false
        if (uri.userInfo != null || uri.fragment != null) {
            return false
        }
        return scheme == "https" || (scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1"))
    }
}
