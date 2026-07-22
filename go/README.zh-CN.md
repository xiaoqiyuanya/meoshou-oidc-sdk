# Meoshou SSO Go OIDC SDK

面向服务端机密客户端的 Go SDK。它支持 OIDC Discovery、带 S256 PKCE 的授权码流程、回调校验、令牌换取与刷新、RS256 ID Token 校验、UserInfo 和 Back-Channel Logout Token 校验。

不支持 Public Client、Android/iOS 令牌存储、嵌入式浏览器登录，以及在移动端保存 Client Secret。

[English](README.md) | [简体中文](README.zh-CN.md)

## 安装

```bash
go get github.com/xiaoqiyuanya/meoshou-oidc-sdk/go@v0.1.0
```

`ClientSecret` 只能保存在接入方服务端的环境变量或密钥管理系统中。

## 登录渠道

Meoshou 是身份经纪方。接入系统在发起授权时选择渠道：

| 渠道 | SDK 调用 | 用户体验 |
| --- | --- | --- |
| Meoshou 本地账号 | `BeginAuthorization()` | 跳转 Meoshou 登录和授权页 |
| 上游 IdP | `BeginAuthorization(WithProvider("github"))` | 直接跳转 GitHub、yuu、qq 等上游授权页 |

无论渠道如何，接入系统接收到的都是 Meoshou 签发的授权码、ID Token 和 `sub`；上游平台令牌不会暴露给接入系统。

## 发起登录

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

request, err := client.BeginAuthorization(meoshouoidc.WithProvider(meoshouoidc.ProviderGitHub))
if err != nil {
    return err
}

// 仅把 state、nonce 和 code verifier 保存在服务端受保护会话中。
http.Redirect(w, r, request.AuthorizationURL, http.StatusFound)
```

回调时必须校验状态并创建接入系统自己的本地会话。不要将原始 Meoshou token 返回给浏览器，也不要把 token、Client Secret、授权码或 PKCE verifier 写入日志。

生产环境的 issuer 和 redirect URI 必须使用 HTTPS；仅本地开发的 `localhost` 或 loopback 地址可使用 HTTP。
