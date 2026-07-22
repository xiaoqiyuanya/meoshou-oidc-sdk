# Meoshou OIDC SDK

用于通过 OpenID Connect 接入 Meoshou SSO 的官方客户端 SDK。

[English](README.md) | [简体中文](README.zh-CN.md)

| SDK | 适用场景 | 目录 |
| --- | --- | --- |
| Go OIDC Client | 服务端机密客户端 | [`go/`](go/) |
| Java OIDC Client | Java 17+ 服务端机密客户端 | [`java/`](java/) |
| Android BFF Client | 使用自身机密客户端后端的 Android 应用 | [`android/`](android/) |

Go 和 Java SDK 支持 Discovery、带 S256 PKCE 的授权码流程、回调校验、换取与刷新令牌、ID Token 校验、UserInfo 和 Back-Channel Logout 校验。Android SDK 使用系统 Custom Tabs 和 BFF 会话流程，不会在设备上保存 Client Secret 或 Meoshou 原始令牌。

## 发布规则

每种语言独立发布。语言 tag 是消费者可复现依赖的版本锚点，也会触发对应的 GitHub Packages 发布工作流。

| SDK | 发布 tag | 分发方式 |
| --- | --- | --- |
| Go | `go/vX.Y.Z` | Go module proxy |
| Java | `java/vX.Y.Z` | GitHub Packages Maven 仓库 |
| Android | `android/vX.Y.Z` | GitHub Packages Maven 仓库 |

Go SDK 已发布 [`go/v0.1.0`](https://github.com/xiaoqiyuanya/meoshou-oidc-sdk/tree/go/v0.1.0)。Java 和 Android 使用 Maven group `io.github.xiaoqiyuanya`，不需要拥有 `meoshou.cn` 域名。

## 安装

### Go

```bash
go get github.com/xiaoqiyuanya/meoshou-oidc-sdk/go@v0.1.0
```

### Java

Java artifact 为 `io.github.xiaoqiyuanya:meoshou-oidc-client`，托管在 GitHub Packages。使用前请准备拥有 `read:packages` 权限的 GitHub Personal Access Token，具体仓库配置见 [`java/README.zh-CN.md`](java/README.zh-CN.md)。

### Android

Android artifact 为 `io.github.xiaoqiyuanya:meoshou-oidc-bff-android`，托管在 GitHub Packages。使用前请准备拥有 `read:packages` 权限的 token，具体 Gradle 配置见 [`android/README.zh-CN.md`](android/README.zh-CN.md)。

## 安全

请按 [SECURITY.md](SECURITY.md) 私下报告漏洞。Issue、日志和示例中不得包含 Client Secret、授权码、Access Token、Refresh Token、ID Token、PKCE verifier 或用户数据。

## 许可证

Copyright 2026 xiaoqiyuanya。

使用 [Apache License 2.0](LICENSE) 发布。
