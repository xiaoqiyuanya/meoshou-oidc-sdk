# Meoshou OIDC SDK

Official client SDKs for applications that integrate with Meoshou SSO through OpenID Connect.

[English](README.md) | [简体中文](README.zh-CN.md)

| Package | Audience | Location |
| --- | --- | --- |
| Go OIDC client | Server-side confidential clients | [`go/`](go/) |
| Java OIDC client | Java 17+ server-side confidential clients | [`java/`](java/) |
| Android BFF client | Android applications using their own confidential-client backend | [`android/`](android/) |

The server-side SDKs implement discovery, Authorization Code flow with S256 PKCE, callback validation, token exchange and refresh, ID Token validation, UserInfo, and back-channel logout verification. The Android SDK intentionally uses Custom Tabs and a backend-for-frontend session flow; it never stores an OAuth client secret or raw Meoshou tokens on the device.

## Releases

Each language is released independently. A language tag is the immutable version anchor for consumers and starts the matching GitHub Packages publication workflow.

| Package | Release tag | Distribution |
| --- | --- | --- |
| Go | `go/vX.Y.Z` | Go module proxy |
| Java | `java/vX.Y.Z` | GitHub Packages Maven registry |
| Android | `android/vX.Y.Z` | GitHub Packages Maven registry |

The Go SDK is available at [`go/v0.1.0`](https://github.com/xiaoqiyuanya/meoshou-oidc-sdk/tree/go/v0.1.0). Java and Android packages use the Maven group `io.github.xiaoqiyuanya`; they do not require ownership of a `meoshou.cn` domain.

## Installation

### Go

```bash
go get github.com/xiaoqiyuanya/meoshou-oidc-sdk/go@v0.1.0
```

### Java

The Java package is `io.github.xiaoqiyuanya:meoshou-oidc-client` in GitHub Packages. Configure a GitHub account name and a personal access token with `read:packages` before resolving it. See [`java/README.md`](java/README.md).

```bash
<dependency>
  <groupId>io.github.xiaoqiyuanya</groupId>
  <artifactId>meoshou-oidc-client</artifactId>
  <version>0.1.0</version>
</dependency>
```

### Android

The Android package is `io.github.xiaoqiyuanya:meoshou-oidc-bff-android` in GitHub Packages. Configure a token with `read:packages`, then pin a release version. See [`android/README.md`](android/README.md).

## Security

Report a vulnerability privately as described in [SECURITY.md](SECURITY.md). Do not include client secrets, authorization codes, access tokens, refresh tokens, ID Tokens, PKCE verifiers, or user data in issues or logs.

## License

Copyright 2026 xiaoqiyuanya.

Licensed under the [Apache License 2.0](LICENSE).
