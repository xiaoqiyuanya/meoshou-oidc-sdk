# Meoshou OIDC BFF Android SDK

This Kotlin Android Library supports mobile apps whose own backend is a Meoshou SSO Confidential Client. It opens the authorization URL in a system Custom Tab and polls that backend for the app's local login session.

It does not hold a Client Secret, collect a Meoshou password, exchange SSO authorization codes, persist SSO tokens, or use a WebView. The host supplies `OidcBffTransport<T>` with its existing protected API client, then maps the completed value `T` into its own session storage.

```kotlin
val client = OidcBffLoginClient(object : OidcBffTransport<LoginResponse> {
    override suspend fun start(): OidcBffStart = api.startOidcLogin().toSdkStart()
    override suspend fun poll(ticket: String): OidcBffPoll<LoginResponse> = api.pollOidcLogin(ticket).toSdkPoll()
})

val start = client.start()
client.launchAuthorization(context, start.authorizationUrl)
val login = client.awaitCompletion(start.ticket)
```

For development, consume it through a Gradle composite build. Before a production consumer is released, publish this module to the approved private Maven repository and pin a release version; do not commit a machine-specific filesystem dependency.

Channel selection (GitHub / yuu / qq) belongs on the host app UI and host backend: the backend calls Meoshou Go/Java SDK with `provider` and returns `authorizationUrl`. This library only opens that URL and polls for the app session.
