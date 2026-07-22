# Meoshou SSO Go OIDC SDK

This SDK is for server-side Confidential Clients. It discovers the Meoshou OIDC provider, creates Authorization Code + S256 PKCE requests, validates callbacks, exchanges and refreshes tokens, verifies RS256 ID Tokens, and fetches UserInfo.

It does not support Public Clients, Android/iOS token storage, browser embedding, or Client Secret storage in a mobile application.

[English](README.md) | [简体中文](README.zh-CN.md)

**Scope:** OIDC relying-party integration only (`/.well-known/openid-configuration`, `/oidc/*`). It does **not** cover the developer console API (`/api/developer/*`). Developer console auth uses SSO account cookies and `POST /api/developer/bootstrap`; that change does not affect this SDK or existing OIDC clients.

## Install

```bash
go get github.com/xiaoqiyuanya/meoshou-oidc-sdk/go@v0.1.0
```

Keep `ClientSecret` only in the relying party server's environment or secret manager.

## Login channels

Meoshou acts as an **identity broker**. The relying party (墨小守 / MeowScribe / …) chooses the channel when starting authorization:

| Channel | SDK call | User experience |
|---------|----------|-----------------|
| Local Meoshou account | `BeginAuthorization()` | Redirect → Meoshou `/login` (email/phone password) → consent → code back to RP |
| Upstream IdP | `BeginAuthorization(WithProvider("github"))` | Redirect → **straight to GitHub/屿U/QQ…** (no Meoshou password page) → Meoshou callback → code back to RP |

In both cases the RP still receives a **Meoshou** authorization code, ID Token, and `sub`. Upstream tokens never leave Meoshou.

Built-in codes: `github`, `yuu`, `qq`, `wechat`, `weibo` (constants `ProviderGitHub`, `ProviderYuu`, …).

### Prerequisites (admin)

1. **Enable the platform** in Admin → 第三方登录平台 (Client ID / Secret, Enabled).
2. **Allow the platform on the plan** attached to the OIDC client (`AllowedPlatforms`). Empty allowlist means all platforms; a non-empty list must include `local` for password login and e.g. `github` for GitHub.

Without both, `?provider=github` fails at authorize time.

### Flow (upstream channel on the product UI)

```mermaid
sequenceDiagram
    actor User
    participant RP as 墨小守 / MeowScribe
    participant SSO as Meoshou SSO
    participant IdP as GitHub / 屿U / QQ

    User->>RP: 点击「GitHub 登录」
    RP->>SSO: GET /oidc/authorize?...&provider=github
    SSO->>IdP: 302 直跳上游授权
    User->>IdP: 同意授权
    IdP->>SSO: /oidc/provider_callback
    SSO->>SSO: 绑定/创建本平台用户
    SSO->>RP: 302 code + state
    RP->>SSO: POST /oidc/token
    SSO->>RP: access_token + id_token (Meoshou sub)
```

### Flow (local Meoshou account)

```mermaid
sequenceDiagram
    actor User
    participant RP as 墨小守 / MeowScribe
    participant SSO as Meoshou SSO

    User->>RP: 点击「喵守账号登录」
    RP->>SSO: GET /oidc/authorize?...（无 provider）
    SSO->>User: 302 /login?oidc_request=…
    User->>SSO: 邮箱/手机密码登录 + 同意授权
    SSO->>RP: 302 code + state
    RP->>SSO: POST /oidc/token
    SSO->>RP: access_token + id_token
```

## Start Login (local account)

```go
client, err := meoshouoidc.Discover(ctx, meoshouoidc.Config{
    IssuerURL:    os.Getenv("MEOSHOU_OIDC_ISSUER"),
    ClientID:     os.Getenv("MEOSHOU_OIDC_CLIENT_ID"),
    ClientSecret: os.Getenv("MEOSHOU_OIDC_CLIENT_SECRET"),
    RedirectURL:  "https://app.example.com/auth/meoshou/callback",
    Scopes:       []string{meoshouoidc.ScopeOpenID, meoshouoidc.ScopeProfile, meoshouoidc.ScopeOfflineAccess},
})
if err != nil {
    return err
}
request, err := client.BeginAuthorization()
if err != nil {
    return err
}

// Store request.State, request.Nonce, and request.CodeVerifier only in the
// user's server-side session before redirecting to request.AuthorizationURL.
http.Redirect(w, r, request.AuthorizationURL, http.StatusFound)
```

## Start Login (GitHub / 屿U / QQ …)

Show the channel button on the **product** login UI, then:

```go
request, err := client.BeginAuthorization(meoshouoidc.WithProvider(meoshouoidc.ProviderGitHub))
// or: WithProvider("yuu"), WithProvider("qq"), ...
if err != nil {
    return err
}
http.Redirect(w, r, request.AuthorizationURL, http.StatusFound)
```

Existing callers of `BeginAuthorization()` with no options are unchanged and keep the local SSO login page.

## Handle Callback

```go
request := loadAuthorizationRequestFromServerSession(r)
tokens, err := client.Exchange(r.Context(), request, requestURL(r))
if err != nil {
    return err
}

// Create the relying party's own session. Do not return the raw Meoshou token
// to a browser unless the relying party has a separate, reviewed reason.
saveLocalSession(w, r, tokens.Subject)
```

`Exchange` rejects changed redirect URIs, state mismatches, authorization errors, missing ID Tokens, invalid signatures, incorrect issuer/audience/expiry, and nonce mismatches. Callback handling is identical for local and upstream channels.

## Refresh And Logout

Store refresh tokens only in server-side protected storage. `Refresh` verifies the returned ID Token and returns the rotated token set. On refresh failure, global logout, or a local session logout, delete the relying party session and stored refresh token, then require a new authorization request.

The SDK also exposes `VerifyBackchannelLogout` for signed OIDC Back-Channel Logout Tokens. The relying party must map the returned subject to its own account and revoke its own sessions; the SDK never owns local session state.

The SDK does not retain tokens or secrets after a method returns. Do not JSON-encode `AuthorizationRequest` or `TokenSet` into a browser response; their sensitive fields are excluded from JSON as a defense-in-depth measure, but the host must still use protected server-side session storage. Production issuer and redirect URLs must use HTTPS; HTTP is accepted only for localhost/loopback development.
