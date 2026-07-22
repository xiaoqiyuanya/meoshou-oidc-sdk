# Meoshou SSO Java OIDC SDK

面向 Java 17+ 服务端机密客户端的 Maven SDK，支持 Discovery、S256 PKCE 授权码流程、回调校验、令牌换取与刷新、RS256 ID Token 校验和 UserInfo。

不支持 Public Client、Android/iOS 令牌存储、嵌入式浏览器或在移动端保存 Client Secret。

[English](README.md) | [简体中文](README.zh-CN.md)

## 本地构建

```bash
cd java
mvn test
```

开发版本坐标为 `io.github.xiaoqiyuanya:meoshou-oidc-client:0.1.0-SNAPSHOT`。

## GitHub Packages 安装

正式 artifact 发布到 `https://maven.pkg.github.com/xiaoqiyuanya/meoshou-oidc-sdk`。使用者需要 GitHub 用户名，以及拥有 `read:packages` 权限的 Personal Access Token。设置 `GITHUB_ACTOR` 和 `GH_PACKAGES_TOKEN` 后，在 Maven `settings.xml` 中配置：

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

在项目 POM 中加入仓库与依赖：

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

## 登录渠道

Meoshou 是身份经纪方，接入系统在发起授权时选择渠道：`beginAuthorization()` 使用 Meoshou 本地账号；`beginAuthorization("github")` 可直达 GitHub 等上游 IdP。无论渠道如何，应用最终获得的都是 Meoshou 签发的授权码、ID Token 和 `sub`。

Client Secret 只能保存在接入系统的服务端环境变量或密钥管理系统中，不能暴露给浏览器、移动应用、提交到 Git、日志或错误响应。

详细的回调、刷新、UserInfo 与安全约束请阅读英文规范文档；中英文 API 与版本说明应以同一 release tag 为准。
