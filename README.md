# Meoshou OIDC SDK

Official client SDKs for applications that integrate with Meoshou SSO through OpenID Connect.

| Package | Audience | Location |
| --- | --- | --- |
| Go OIDC client | Server-side confidential clients | [`go/`](go/) |
| Java OIDC client | Java 17+ server-side confidential clients | [`java/`](java/) |
| Android BFF client | Android applications using their own confidential-client backend | [`android/`](android/) |

The server-side SDKs implement discovery, Authorization Code flow with S256 PKCE, callback validation, token exchange and refresh, ID Token validation, UserInfo, and back-channel logout verification. The Android SDK intentionally uses Custom Tabs and a backend-for-frontend session flow; it never stores an OAuth client secret or raw Meoshou tokens on the device.

## Installation

### Go

```bash
go get github.com/xiaoqiyuanya/meoshou-oidc-sdk/go
```

### Java

The Java package is published as `cn.meoshou:meoshou-oidc-client`. Until it is available in Maven Central or the selected repository, build it locally:

```bash
cd java
mvn test
```

### Android

The Android package is a Gradle library with coordinates `cn.meoshou:meoshou-oidc-bff-android`. Use a Gradle composite build for development, then depend on a pinned version from the selected Maven repository.

## Security

Report a vulnerability privately as described in [SECURITY.md](SECURITY.md). Do not include client secrets, authorization codes, access tokens, refresh tokens, ID Tokens, PKCE verifiers, or user data in issues or logs.

## License

Copyright 2026 xiaoqiyuanya.

Licensed under the [Apache License 2.0](LICENSE).
