import org.gradle.api.publish.maven.MavenPublication

plugins {
    id("com.android.library") version "8.12.1"
    id("org.jetbrains.kotlin.android") version "2.0.21"
    id("maven-publish")
}

group = "io.github.xiaoqiyuanya"
version = providers.gradleProperty("version").orElse("0.1.0-SNAPSHOT").get()

android {
    namespace = "cn.meoshou.oidc.bff"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    kotlinOptions {
        jvmTarget = "11"
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

dependencies {
    implementation("androidx.browser:browser:1.8.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.7.3")

    testImplementation("junit:junit:4.13.2")
}

afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("release") {
                from(components["release"])
                artifactId = "meoshou-oidc-bff-android"

                pom {
                    name.set("Meoshou OIDC BFF Android SDK")
                    description.set("Android Custom Tabs and BFF session client for Meoshou SSO.")
                    url.set("https://github.com/xiaoqiyuanya/meoshou-oidc-sdk")

                    licenses {
                        license {
                            name.set("Apache License, Version 2.0")
                            url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                        }
                    }

                    developers {
                        developer {
                            id.set("xiaoqiyuanya")
                            name.set("xiaoqiyuanya")
                        }
                    }

                    scm {
                        connection.set("scm:git:https://github.com/xiaoqiyuanya/meoshou-oidc-sdk.git")
                        developerConnection.set("scm:git:ssh://git@github.com/xiaoqiyuanya/meoshou-oidc-sdk.git")
                        url.set("https://github.com/xiaoqiyuanya/meoshou-oidc-sdk")
                    }
                }
            }
        }

        repositories {
            maven {
                name = "GitHubPackages"
                url = uri("https://maven.pkg.github.com/xiaoqiyuanya/meoshou-oidc-sdk")
                credentials {
                    username = System.getenv("GITHUB_ACTOR")
                    password = System.getenv("GITHUB_TOKEN")
                }
            }
        }
    }
}
