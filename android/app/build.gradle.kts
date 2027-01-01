import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val previewSigningEnv = listOf(
    "KTEST_PREVIEW_KEYSTORE_PATH", "KTEST_PREVIEW_KEYSTORE_PASSWORD",
    "KTEST_PREVIEW_KEY_ALIAS", "KTEST_PREVIEW_KEY_PASSWORD"
).associateWith { providers.environmentVariable(it).orNull }
val previewSigningEnabled = providers.environmentVariable("KTEST_REQUIRE_PREVIEW_SIGNING")
    .orNull == "true" || previewSigningEnv.values.any { it != null }
if (previewSigningEnabled) {
    require(previewSigningEnv.values.all { !it.isNullOrBlank() }) {
        "Preview signing requires KTEST_PREVIEW_KEYSTORE_PATH, KTEST_PREVIEW_KEYSTORE_PASSWORD, KTEST_PREVIEW_KEY_ALIAS and KTEST_PREVIEW_KEY_PASSWORD."
    }
    val keystore = File(previewSigningEnv.getValue("KTEST_PREVIEW_KEYSTORE_PATH")!!)
    require(keystore.isAbsolute && keystore.isFile) {
        "Preview signing requires an existing absolute PKCS12 keystore path."
    }
}

android {
    namespace = "com.nishef.ktest"
    ndkVersion = "30.0.16248370"
    compileSdk {
        version = release(37) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        applicationId = "com.nishef.ktest"
        minSdk = 29
        targetSdk = 35
        versionCode = providers.gradleProperty("ktestVersionCode").orNull?.toInt() ?: 26
        versionName = providers.gradleProperty("ktestVersionName").orNull ?: "0.5.6-preview"
        ndk { abiFilters += (providers.gradleProperty("ktestAbis").orNull
            ?.split(",") ?: listOf("armeabi-v7a", "arm64-v8a")) }
    }

    if (previewSigningEnabled) {
        signingConfigs {
            create("preview") {
                storeFile = file(previewSigningEnv.getValue("KTEST_PREVIEW_KEYSTORE_PATH")!!)
                storeType = "PKCS12"
                storePassword = previewSigningEnv.getValue("KTEST_PREVIEW_KEYSTORE_PASSWORD")
                keyAlias = previewSigningEnv.getValue("KTEST_PREVIEW_KEY_ALIAS")
                keyPassword = previewSigningEnv.getValue("KTEST_PREVIEW_KEY_PASSWORD")
            }
        }
        buildTypes {
            getByName("debug") {
                signingConfig = signingConfigs.getByName("preview")
            }
        }
    }

    val minify = providers.gradleProperty("ktestMinify").orNull != "false"
    buildTypes {
        listOf("debug", "release").forEach { name ->
            getByName(name) {
                isMinifyEnabled = minify
                isShrinkResources = minify
                proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            }
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        jniLibs.useLegacyPackaging = true
        jniLibs.keepDebugSymbols += setOf(
            "**/libaether.so", "**/libpsiphon-tunnel-core.so", "**/liblyrebird.so", "**/libciadpi.so", "**/libxray.so",
            "**/liblantern.so"
        )
    }

}

dependencies {
    testImplementation("org.json:json:20250517")
    testImplementation("junit:junit:4.13.2")
    implementation(files("libs/mobilebridge.aar"))
    implementation(files("libs/hev-socks5-tunnel.aar"))
    val composeBom = platform("androidx.compose:compose-bom:2026.12.00")
    implementation(composeBom)
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("com.google.zxing:core:3.5.3")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.1")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
}
