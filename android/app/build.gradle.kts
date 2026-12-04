// WhiteDawn Сейф для Android. Собирается скриптом исходники\build-android.ps1.
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Ключ подписи WhiteDawn: путь к .jks и файлу с паролем передаёт build-android.ps1 (пароль в лог не попадает)
val storeFilePath = (findProperty("wd.storeFile") as String?) ?: ""
val storePassFile = (findProperty("wd.storePassFile") as String?) ?: ""

android {
    namespace = "com.whitedawn.safe"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.whitedawn.safe"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"
    }

    signingConfigs {
        create("whitedawn") {
            if (storeFilePath.isNotEmpty()) {
                storeFile = file(storeFilePath)
                val pass = file(storePassFile).readText().trim()
                storePassword = pass
                keyAlias = "whitedawn"
                keyPassword = pass
                storeType = "pkcs12"
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName(if (storeFilePath.isNotEmpty()) "whitedawn" else "debug")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true }
    testOptions {
        unitTests.all { it.systemProperty("wd.fixture", (findProperty("wd.fixture") as String?) ?: "") }
    }
    packaging { resources.excludes += "/META-INF/{AL2.0,LGPL2.1}" }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.09.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.5")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    testImplementation("junit:junit:4.13.2")
}
