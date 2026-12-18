plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

// Single source of truth for the Android app's release version (`mobile/android/VERSION`),
// shared at compile time with `crates/telrio-ffi/src/android.rs`.
val appVersion = rootProject.file("VERSION").readText().trim()
val (major, minor, patch) = Regex("""^(\d+)\.(\d+)\.(\d+)$""")
    .matchEntire(appVersion)!!
    .destructured

android {
    namespace = "com.xinvexo.telrio"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    ndkVersion = "26.3.11579264"

    defaultConfig {
        applicationId = "com.xinvexo.telrio"
        minSdk = 28
        targetSdk = 36
        versionCode = major.toInt() * 1_000_000 + minor.toInt() * 1_000 + patch.toInt()
        versionName = appVersion
        ndk { abiFilters += "arm64-v8a" }
    }

    // The system puts an app in the place of another only if one key signed both: a
    // release's is the keystore named here, under the alias `telrio`. Without one the
    // package is signed with this machine's debug key, and replaces only its own builds.
    signingConfigs {
        System.getenv("TELRIO_ANDROID_KEYSTORE")?.let { keystore ->
            create("release") {
                storeFile = file(keystore)
                storePassword = System.getenv("TELRIO_ANDROID_KEYSTORE_PASSWORD")
                keyAlias = "telrio"
                keyPassword = System.getenv("TELRIO_ANDROID_KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures { compose = true }
    sourceSets["main"].jniLibs.srcDir(layout.buildDirectory.dir("rustJni"))
}

kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }

val buildRust by tasks.registering(Exec::class) {
    val workspace = rootProject.file("../..")
    val output = layout.buildDirectory.dir("rustJni/arm64-v8a").get().asFile
    inputs.files(workspace.resolve("Cargo.toml"), workspace.resolve("Cargo.lock"))
    for (crate in listOf("core", "ffi", "proto", "tls")) {
        inputs.dir(workspace.resolve("crates/telrio-$crate"))
    }
    inputs.file(rootProject.file("VERSION"))
    inputs.file(rootProject.file("build-rust-android.sh"))
    outputs.file(output.resolve("libtelrio_ffi.so"))
    workingDir(workspace)
    commandLine("bash", "mobile/android/build-rust-android.sh", android.ndkDirectory, output)
}

tasks.named("preBuild") { dependsOn(buildRust) }

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.08.01"))
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    testImplementation("junit:junit:4.13.2")
}
