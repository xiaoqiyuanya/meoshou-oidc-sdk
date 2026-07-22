# Meoshou OIDC BFF Android SDK

这是一个 Kotlin Android Library，适用于后端自身已作为 Meoshou SSO 机密客户端接入的移动应用。它通过系统 Custom Tab 打开授权地址，并轮询应用后端取得应用自己的本地登录会话。

SDK 不保存 Client Secret、不收集 Meoshou 密码、不交换 SSO 授权码、不持久化 SSO token，也不使用 WebView。宿主应用通过已有的受保护 API 客户端实现 `OidcBffTransport<T>`，并自行保存登录完成后的本地会话。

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

## GitHub Packages 安装

artifact 发布到 `https://maven.pkg.github.com/xiaoqiyuanya/meoshou-oidc-sdk`。使用者需要 GitHub 用户名和拥有 `read:packages` 权限的 Personal Access Token。在 `~/.gradle/gradle.properties` 中配置：

```properties
gpr.user=YOUR_GITHUB_USERNAME
gpr.key=YOUR_GITHUB_TOKEN
```

在宿主项目中添加仓库与依赖：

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

公开 Kotlin package 为 `cn.meoshou.oidc.bff`。本地开发可使用 Gradle composite build，但不得提交机器相关的文件系统依赖。

GitHub、yuu、qq 等渠道由宿主应用 UI 与后端选择：后端调用 Meoshou Go/Java SDK 带上 `provider` 参数并返回 `authorizationUrl`，Android SDK 仅负责打开地址和轮询应用会话。
