# Meoshou SSO Java OIDC SDK

This Java 17+ Maven library is for server-side Confidential Clients. It discovers the Meoshou OIDC provider, creates Authorization Code + S256 PKCE requests, validates callbacks, exchanges and refreshes tokens, verifies RS256 ID Tokens, and fetches UserInfo.

It does not support Public Clients, Android/iOS token storage, embedded browser login, or Client Secret storage in a mobile application.

[English](README.md) | [简体中文](README.zh-CN.md)

## Local Build

```bash
cd java
mvn test
```

The development version is `io.github.xiaoqiyuanya:meoshou-oidc-client:0.1.0-SNAPSHOT`. The library depends on Apache-2.0 licensed Nimbus `oauth2-oidc-sdk` 11.20.

## GitHub Packages

Release artifacts are published to `https://maven.pkg.github.com/xiaoqiyuanya/meoshou-oidc-sdk`. A consumer needs a GitHub account name and a personal access token with `read:packages`. Set `GITHUB_ACTOR` and `GH_PACKAGES_TOKEN`, then configure Maven:

```xml
<settings>
  <servers>
    <server>
      <id>github</id>
      <username>${env.GITHUB_ACTOR}</username>
      <password>${env.GH_PACKAGES_TOKEN}</password>
    </server>
  </servers>
</settings>
```

```xml
<repositories>
  <repository>
    <id>github</id>
    <url>https://maven.pkg.github.com/xiaoqiyuanya/meoshou-oidc-sdk</url>
  </repository>
</repositories>

<dependency>
  <groupId>io.github.xiaoqiyuanya</groupId>
  <artifactId>meoshou-oidc-client</artifactId>
  <version>0.1.0</version>
</dependency>
```

## Login channels

Meoshou is an identity broker. The relying party chooses the channel when starting authorization:

| Channel | Call | UX |
|---------|------|----|
| Local Meoshou account | `beginAuthorization()` | Meoshou `/login` password page |
| Upstream IdP | `beginAuthorization("github")` | Straight to GitHub / yuu / qq / … |

Tokens and `sub` are always Meoshou's. Admin must enable the platform and allow it on the client's plan (`AllowedPlatforms`). See the root [`README.md`](../README.md) and [`go/README.md`](../go/README.md) for mermaid flows.

## Start Login (local)

```java
import cn.meoshou.oidc.AuthorizationRequest;
import cn.meoshou.oidc.Client;
import cn.meoshou.oidc.Config;
import java.util.List;

Config config = Config.builder(
        System.getenv("MEOSHOU_OIDC_ISSUER"),
        System.getenv("MEOSHOU_OIDC_CLIENT_ID"),
        System.getenv("MEOSHOU_OIDC_CLIENT_SECRET"),
        "https://app.example.com/auth/meoshou/callback"
).scopes(List.of(Config.SCOPE_OPENID, Config.SCOPE_PROFILE, Config.SCOPE_OFFLINE_ACCESS)).build();

Client client = Client.discover(config);
AuthorizationRequest transaction = client.beginAuthorization();

// Store state, nonce, and codeVerifier only in the user's protected server-side session.
saveServerSideLoginTransaction(request, transaction);
response.sendRedirect(transaction.authorizationUri().toString());
```

## Start Login (GitHub / 屿U / QQ …)

Show the button on the **product** UI, then:

```java
AuthorizationRequest transaction = client.beginAuthorization("github");
// or "yuu", "qq", "wechat", "weibo"
saveServerSideLoginTransaction(request, transaction);
response.sendRedirect(transaction.authorizationUri().toString());
```

Keep `MEOSHOU_OIDC_CLIENT_SECRET` in the relying party server's environment or secret manager. Do not expose it in browser code, mobile apps, YAML committed to source control, logs, or error responses.

## Handle Callback

```java
import cn.meoshou.oidc.TokenSet;

AuthorizationRequest transaction = loadServerSideLoginTransaction(request);
TokenSet tokens = client.exchange(transaction, requestUri(request));

// Create the relying party's own session. Keep the raw Meoshou tokens only in
// protected server-side storage, never in a browser response.
saveLocalSession(request, response, tokens.subject());
saveProtectedTokens(request, tokens);
```

`exchange` rejects a changed redirect URI, duplicate callback parameters, state mismatches, authorization errors, missing ID Tokens, non-RS256 signatures, incorrect issuer/audience/expiry, and nonce mismatches. Production issuer and redirect URIs must use HTTPS. HTTP is accepted only for literal loopback addresses or `localhost` during local development. Callback handling is the same for local and upstream channels.

## Refresh, UserInfo, And Logout

```java
TokenSet refreshed = client.refresh(loadProtectedRefreshToken(request));
var profile = client.userInfo(refreshed.accessToken());
```

On refresh failure, SSO global logout, a local logout, or a password-reset/session-version change, delete the relying party session and all stored raw tokens, then begin a new authorization request. The SDK does not retain tokens or secrets after a method returns.

The SDK intentionally redirects through the system browser for authorization. It removes protocol implementation work for a relying party server; it does not bypass the OIDC browser login and consent flow for the **local** channel. Upstream channels skip the Meoshou password page by design.

## Security Properties

- Confidential Client Secret is required; this package has no Public Client mode.
- Discovery, token and UserInfo requests use a 10 second connect/read bound and do not follow redirects.
- Discovery metadata is parsed with Nimbus. JWKS is fetched through Nimbus with a 1 MiB response limit; ID Tokens must be RS256 and are verified against the discovered JWKS.
- `state` and ID Token `nonce` checks use constant-time comparison. Callback scheme, host, effective port, path, configured query, and callback parameter cardinality are checked exactly.
- `Config`, `AuthorizationRequest`, and `TokenSet` do not expose sensitive values from `toString()`. Do not add a JSON serializer or log raw tokens, secrets, `state`, `nonce`, or PKCE verifier values.
