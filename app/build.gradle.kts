plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.dnsshield"
    compileSdk = 34

    // Постоянный ключ подписи лежит в корне репозитория. Без него CI-сборки
    // подписывались случайным debug-кейсом каждого прогона, и обновление
    // с установленной версии падало с конфликтом подписей.
    signingConfigs {
        create("dnsshield") {
            storeFile = rootProject.file("dnsshield.jks")
            storePassword = "dnsshield"
            keyAlias = "dnsshield"
            keyPassword = "dnsshield"
        }
    }

    defaultConfig {
        applicationId = "com.dnsshield"
        minSdk = 26
        targetSdk = 34
        versionCode = 4
        versionName = (project.findProperty("versionName") as String?) ?: "1.0.3"
    }

    buildTypes {
        debug {
            signingConfig = signingConfigs.getByName("dnsshield")
        }
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("dnsshield")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.09.03"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.lifecycle:lifecycle-service:2.8.6")
}