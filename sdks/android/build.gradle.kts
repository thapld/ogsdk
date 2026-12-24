plugins {
    id("com.android.library")
    kotlin("android")
}

android {
    namespace = "com.ogsstudio.sdk"
    compileSdk = 35

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    flavorDimensions += "ogsProfile"
    productFlavors {
        create("storeSafe") {
            dimension = "ogsProfile"
            buildConfigField("String", "OGS_BUILD_PROFILE", "\"STORE_SAFE\"")
            buildConfigField("boolean", "OGS_STORE_ONLY_BILLING", "true")
        }
        create("webPortalMiniapp") {
            dimension = "ogsProfile"
            buildConfigField("String", "OGS_BUILD_PROFILE", "\"WEB_PORTAL_MINIAPP\"")
            buildConfigField("boolean", "OGS_STORE_ONLY_BILLING", "false")
        }
        create("whitelabelCasino") {
            dimension = "ogsProfile"
            buildConfigField("String", "OGS_BUILD_PROFILE", "\"WHITELABEL_CASINO\"")
            buildConfigField("boolean", "OGS_STORE_ONLY_BILLING", "false")
        }
        create("quicksdkShim") {
            dimension = "ogsProfile"
            buildConfigField("String", "OGS_BUILD_PROFILE", "\"QUICKSDK_SHIM\"")
            buildConfigField("boolean", "OGS_STORE_ONLY_BILLING", "false")
        }
    }

    sourceSets {
        getByName("webPortalMiniapp") {
            java.srcDirs("src/nonStore/kotlin")
        }
        getByName("whitelabelCasino") {
            java.srcDirs("src/nonStore/kotlin")
        }
        getByName("quicksdkShim") {
            java.srcDirs("src/nonStore/kotlin")
        }
    }

    buildFeatures {
        buildConfig = true
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
