# Meoshou OIDC BFF Android SDK

This Kotlin Android Library supports mobile apps whose own backend is a Meoshou SSO Confidential Client. It opens the authorization URL in a system Custom Tab and polls that backend for the app's local login session.

It does not hold a Client Secret, collect a Meoshou password, exchange SSO authorization codes, persist SSO tokens, or use a WebView. The host supplies `OidcBffTransport<T>` with its existing protected API client, then maps the completed value `T` into its own session storage.

[English](README.md) | [简体中文](README.zh-CN.md)

```kotlin
val client = OidcBffLoginClient(object : OidcBffTransport<LoginResponse> {
    override suspend fun start(): OidcBffStart = api.startOidcLogin().toSdkStart()
    override suspend fun poll(ticket: String): OidcBffPoll<LoginResponse> = api.pollOidcLogin(ticket).toSdkPoll()
})

val start = client.start()
client.launchAuthorization(context, start.authorizationUrl)
val login = client.awaitCompletion(start.ticket)
```

## GitHub Packages

Release artifacts are published to `https://maven.pkg.github.com/xiaoqiyuanya/meoshou-oidc-sdk`. A consumer needs a GitHub account name and a personal access token with `read:packages`. Add the credentials to `~/.gradle/gradle.properties`:

```properties
gpr.user=YOUR_GITHUB_USERNAME
gpr.key=YOUR_GITHUB_TOKEN
```

Then configure the repository and dependency in the consuming project:

```kotlin
repositories {
    maven {
        url = uri("https://maven.pkg.github.com/xiaoqiyuanya/meoshou-oidc-sdk")
        credentials {
            username = providers.gradleProperty("gpr.user").orNull
                ?: System.getenv("GITHUB_ACTOR")
            password = providers.gradleProperty("gpr.key").orNull
                ?: System.getenv("GH_PACKAGES_TOKEN")
        }
    }
}

dependencies {
    implementation("io.github.xiaoqiyuanya:meoshou-oidc-bff-android:0.1.0")
}
```

The public Kotlin package is `cn.meoshou.oidc.bff`. For development, a Gradle composite build remains supported; do not commit a machine-specific filesystem dependency.

Channel selection (GitHub / yuu / qq) belongs on the host app UI and host backend: the backend calls Meoshou Go/Java SDK with `provider` and returns `authorizationUrl`. This library only opens that URL and polls for the app session.
