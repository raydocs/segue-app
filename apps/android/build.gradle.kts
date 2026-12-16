plugins {
    id("com.android.application") version "8.9.1"
    id("org.jetbrains.kotlin.android") version "2.1.20"
    id("org.jetbrains.kotlin.plugin.compose") version "2.1.20"
}

android {
    namespace = "app.segue.android"
    compileSdk = 35
    defaultConfig {
        applicationId = "app.segue.android"
        minSdk = 29
        targetSdk = 35
        versionCode = 12
        versionName = "0.1.11"
        ndk { abiFilters += "arm64-v8a" }
    }
    buildFeatures { compose = true; buildConfig = true }
    buildTypes {
        configureEach {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
        debug {
            applicationIdSuffix = ".lab"
            versionNameSuffix = "-lab"
            isDebuggable = false
            manifestPlaceholders["label"] = "Segue 测试"
        }
        release { manifestPlaceholders["label"] = "Segue" }
    }
    sourceSets["main"].apply {
        jniLibs.srcDir("build/jni")
        java.srcDir("build/adapter")
    }
    for (mode in listOf("debug", "release")) sourceSets[mode].assets.srcDir("build/cloud/$mode")
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    testOptions.unitTests {
        isIncludeAndroidResources = true
        all {
            it.systemProperty("robolectric.dependency.repo.url", "https://repo.maven.apache.org/maven2")
            it.systemProperty("java.library.path", file("native/target/debug").absolutePath)
            it.maxHeapSize = "1500m"
        }
    }
}

val nativeBuild = tasks.register<Exec>("buildNative") {
    commandLine("./build-native.sh")
}
androidComponents.onVariants { variant ->
    val mode = variant.name
    val cap = mode.replaceFirstChar { it.uppercase() }
    val cloud = tasks.register<Exec>("seal${cap}Cloud") {
        commandLine("node", "seal-cloud.mjs", mode)
    }
    tasks.matching { it.name == "pre${cap}Build" }.configureEach {
        dependsOn(cloud, nativeBuild)
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.04.01"))
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.15.1")
    testImplementation("androidx.compose.ui:ui-test-junit4")
}
