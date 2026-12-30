// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.w3c.dom.Element
import java.io.File
import java.io.StringReader
import java.nio.charset.StandardCharsets
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.LocalTime
import java.time.ZoneOffset
import java.time.ZonedDateTime
import java.time.temporal.ChronoUnit
import java.util.Properties
import java.util.zip.ZipFile
import javax.xml.parsers.DocumentBuilderFactory

val cargoTargetDir =
    providers
        .environmentVariable("CARGO_TARGET_DIR")
        .orElse(File(System.getProperty("java.io.tmpdir"), "refineid-android-cargo-target").absolutePath)
val coreSubmoduleCrates = rootProject.layout.projectDirectory.dir("core/crates")
val rustDebugJniLibs = layout.buildDirectory.dir("rustJniLibs/debug")
val rustReleaseJniLibs = layout.buildDirectory.dir("rustJniLibs/release")
val rappDebugJniLibs = layout.buildDirectory.dir("rapp/jniLibs/debug")
val rappReleaseJniLibs = layout.buildDirectory.dir("rapp/jniLibs/release")
val rappCrateDirectory =
    rootProject.layout.projectDirectory.dir("native/refineid-rapp-android")
val rappHostLibrary =
    File(cargoTargetDir.get(), "debug/" + System.mapLibraryName("refineid_rapp"))
val docSignDebugJniLibs = layout.buildDirectory.dir("docSign/jniLibs/debug")
val docSignReleaseJniLibs = layout.buildDirectory.dir("docSign/jniLibs/release")
val docSignCrateDirectory =
    rootProject.layout.projectDirectory.dir("native/refineid-doc-sign-android")
val docSignHostLibrary =
    File(cargoTargetDir.get(), "debug/" + System.mapLibraryName("refineid_doc_sign_android"))

// The NDK build and Android package must agree on the minimum API.
object AndroidApi {
    const val MINIMUM = 33
    const val TARGET = 37
    const val MINOR = 2
}

val defaultAndroidAbis = listOf("arm64-v8a", "x86_64")
val androidAbis =
    providers
        .gradleProperty("refineidAndroidAbis")
        .orNull
        ?.split(",")
        ?.map { it.trim() }
        ?.filter { it.isNotEmpty() }
        ?.takeIf { it.isNotEmpty() }
        ?: defaultAndroidAbis
val abiTargetArgs = androidAbis.flatMap { abi -> listOf("-t", abi) }

// Kotlin compiles on the JDK the Gradle daemon runs on: the one version
// gradle/gradle-daemon-jvm.properties names, which updateDaemonJvm writes.
val daemonJvmPropertiesFile = rootProject.layout.projectDirectory.file("gradle/gradle-daemon-jvm.properties")
val daemonJvmVersionKey = "toolchainVersion"
val javaToolchainVersion =
    Properties()
        .apply { load(StringReader(providers.fileContents(daemonJvmPropertiesFile).asText.get())) }
        .getProperty(daemonJvmVersionKey)
        .toInt()

// Shared with Scripts/stamp-version.sh. The Play code packs YYMMDD and the UTC time bucket.
object VersionFormat {
    const val CALENDAR_YEAR_BASE = 2000
    const val TWO_DIGIT_YEAR_MODULUS = 100
    const val BUILD_NUMBER_HOUR_SCALE = 100
    const val VERSION_CODE_HOUR_SCALE = 10
    const val MINUTES_PER_VERSION_CODE_BUCKET = 10
    const val VERSION_CODE_YEAR_SCALE = 10_000_000
    const val VERSION_CODE_MONTH_SCALE = 100_000
    const val VERSION_CODE_DAY_SCALE = 1_000
    const val MINIMUM_GOOGLE_PLAY_VERSION_CODE = 1
    const val MAXIMUM_GOOGLE_PLAY_VERSION_CODE = 2_100_000_000
}

// --- Feature gates ---------------------------------------------------------
//
// One flag turns a feature on or off, and it reaches the artifact where the
// platform decides whether the feature exists: a BuildConfig constant the
// entry points read, and a manifest placeholder that declares the feature's
// components enabled or disabled. A gated-off feature therefore offers nothing
// to a caller even if its code is reached another way. The defaults follow the
// Apple product's Config/Features.xcconfig: on in the development build type,
// off in the one that ships. A build overrides both with -P, naming the gate
// exactly; a property that looks like a gate but is not one fails the build
// instead of being ignored the way Gradle ignores an unknown property.
val featureIdenticardIdentityAsPasskeyConstant = "FEATURE_IDENTYCARD_IDENTITY_AS_PASSKEY"
val featureGatePropertyPrefix = "FEATURE_"
val unknownFeatureGateProperties =
    providers
        .gradlePropertiesPrefixedBy(featureGatePropertyPrefix)
        .get()
        .keys
        .filter { it != featureIdenticardIdentityAsPasskeyConstant }
require(unknownFeatureGateProperties.isEmpty()) {
    "unknown feature gate property: " + unknownFeatureGateProperties.joinToString()
}
val featureIdenticardIdentityAsPasskeyOverride =
    providers
        .gradleProperty(featureIdenticardIdentityAsPasskeyConstant)
        .map { value ->
            require(value == "true" || value == "false") {
                "$featureIdenticardIdentityAsPasskeyConstant must be true or false (got '$value')"
            }
            value.toBoolean()
        }
val featureIdenticardIdentityAsPasskeyInDevelopment =
    featureIdenticardIdentityAsPasskeyOverride.orNull ?: true
val featureIdenticardIdentityAsPasskeyInRelease =
    featureIdenticardIdentityAsPasskeyOverride.orNull ?: false
val featureIdenticardIdentityAsPasskeyComponents =
    listOf(
        "fi.refineid.android.passkey.CardPasskeyProviderService",
        "fi.refineid.android.passkey.PasskeyCeremonyActivity",
    )

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.detekt)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.play.publisher)
}

detekt {
    buildUponDefaultConfig = true
    config.setFrom(rootProject.files("config/detekt/detekt.yml", "config/detekt/numbers.yml"))
    basePath.set(rootProject.layout.projectDirectory)
}

// The standard Android Detekt task omits variant and instrumented sources.
// Also enforce the numeric rule across every authored Kotlin source set.
val checkSourceNumbers by tasks.registering(dev.detekt.gradle.Detekt::class) {
    setSource(fileTree("src") { include("**/*.kt") })
    buildUponDefaultConfig.set(false)
    config.setFrom(rootProject.files("config/detekt/numbers.yml"))
}

// A partially staged file or a separate outgoing ref can differ from the
// checkout. Lint its stored Kotlin and policy together, without checking it out.
tasks.register<dev.detekt.gradle.Detekt>("checkSnapshotNumbers") {
    val snapshot = providers.gradleProperty("numberSnapshot").map { file(it) }
    setSource(
        snapshot.map { tree ->
            fileTree(tree) { include("app/src/**/*.kt", "*.gradle.kts", "app/build.gradle.kts") }
        },
    )
    buildUponDefaultConfig.set(false)
    config.setFrom(snapshot.map { it.resolve("config/detekt/numbers.yml") })
}

tasks.named("check") { dependsOn(checkSourceNumbers) }

val versionPropertiesFile = rootProject.layout.projectDirectory.file("version.properties")
val versionProperties =
    Properties().apply {
        if (versionPropertiesFile.asFile.exists()) {
            load(
                StringReader(
                    providers.fileContents(versionPropertiesFile).asText.getOrElse(""),
                ),
            )
        }
    }

// The UTC clock, to the minute, read through a value source: the configuration
// cache records the value and is reused only while the clock still reads it.
// It is read only when versionName or buildNumber is not given.
abstract class LiveUtcMinute : ValueSource<String, ValueSourceParameters.None> {
    override fun obtain(): String =
        ZonedDateTime
            .now(ZoneOffset.UTC)
            .truncatedTo(ChronoUnit.MINUTES)
            .toLocalDateTime()
            .toString()
}

val liveUtcDate by lazy { LocalDateTime.parse(providers.of(LiveUtcMinute::class) {}.get()) }

fun defaultLiveVersionName() =
    "${liveUtcDate.year % VersionFormat.TWO_DIGIT_YEAR_MODULUS}.${liveUtcDate.monthValue}.${liveUtcDate.dayOfMonth}"

fun defaultLiveBuildNumber() =
    (liveUtcDate.hour * VersionFormat.BUILD_NUMBER_HOUR_SCALE + liveUtcDate.minute).toString()

val refineIdVersionName =
    (
        providers.gradleProperty("versionName").orNull
            ?: providers.environmentVariable("VERSION_NAME").orNull
            ?: defaultLiveVersionName()
    ).trim()

val calendarVersionPattern =
    Regex("""([0-9]{2})\.([1-9]|1[0-2])\.([1-9]|[12][0-9]|3[01])""")
val calendarVersionMatch =
    requireNotNull(calendarVersionPattern.matchEntire(refineIdVersionName)) {
        "versionName must use YY.M.D without zero padding (got '$refineIdVersionName')"
    }
val calendarVersionDate =
    calendarVersionMatch.destructured.let { (year, month, day) ->
        LocalDate.of(VersionFormat.CALENDAR_YEAR_BASE + year.toInt(), month.toInt(), day.toInt())
    }

val rawBuildNumber =
    providers.gradleProperty("buildNumber").orNull
        ?: providers.environmentVariable("BUILD_NUMBER").orNull
        ?: defaultLiveBuildNumber()

val refineIdBuildNumber =
    rawBuildNumber.trim().toIntOrNull()
        ?: error("buildNumber must be an integer (got '$rawBuildNumber')")

val buildHour = refineIdBuildNumber / VersionFormat.BUILD_NUMBER_HOUR_SCALE
val buildMinute = refineIdBuildNumber % VersionFormat.BUILD_NUMBER_HOUR_SCALE

require(refineIdBuildNumber >= 0 && buildHour <= LocalTime.MAX.hour && buildMinute <= LocalTime.MAX.minute) {
    "buildNumber must be the UTC time as HHMM (got $refineIdBuildNumber)"
}

val refineIdVersionCode =
    (calendarVersionDate.year - VersionFormat.CALENDAR_YEAR_BASE) * VersionFormat.VERSION_CODE_YEAR_SCALE +
        calendarVersionDate.monthValue * VersionFormat.VERSION_CODE_MONTH_SCALE +
        calendarVersionDate.dayOfMonth * VersionFormat.VERSION_CODE_DAY_SCALE +
        buildHour * VersionFormat.VERSION_CODE_HOUR_SCALE +
        buildMinute / VersionFormat.MINUTES_PER_VERSION_CODE_BUCKET

require(
    refineIdVersionCode in
        VersionFormat.MINIMUM_GOOGLE_PLAY_VERSION_CODE..VersionFormat.MAXIMUM_GOOGLE_PLAY_VERSION_CODE,
) {
    "derived versionCode is outside the Google Play range"
}

val secretsHomeRelativePath = ".signing/refineid"
val secretsHome = File(providers.systemProperty("user.home").get(), secretsHomeRelativePath)
val playPropertiesFile = layout.projectDirectory.file(File(secretsHome, "play.properties").absolutePath)
val playProperties =
    if (playPropertiesFile.asFile.exists()) {
        Properties().apply {
            load(
                StringReader(
                    providers.fileContents(playPropertiesFile).asText.get(),
                ),
            )
        }
    } else {
        null
    }

data class SigningCredentials(
    val storeFile: File,
    val storePassword: String,
    val keyAlias: String,
    val keyPassword: String,
)

// Explicit file-based credentials for automated builders (Linux, no
// Keychain): REFINEID_KEYSTORE_PROPERTIES names an out-of-tree properties
// file in keystore.properties format. The Linux diagnostic builder supplies its own key.
// Local Gradle builds use the SDK debug key and emit unsigned release artifacts.
val keystorePropertiesEnvName = "REFINEID_KEYSTORE_PROPERTIES"
val envKeystorePath = providers.environmentVariable(keystorePropertiesEnvName).orNull
val envKeystoreFile = envKeystorePath?.let { File(it) }?.takeIf { it.isFile }
if (envKeystorePath != null && envKeystoreFile == null) {
    error("$keystorePropertiesEnvName points at '$envKeystorePath', which is not a readable file")
}
if (envKeystoreFile != null && !envKeystoreFile.isAbsolute) {
    error("$keystorePropertiesEnvName must name an absolute file (got '$envKeystorePath')")
}

fun requireKeystoreKey(
    properties: Properties,
    key: String,
    file: File,
): String = requireNotNull(properties.getProperty(key)) { "Missing '$key' in $file" }

val envKeystoreProperties: Properties? =
    envKeystoreFile?.let { keystoreFile ->
        Properties().apply {
            load(
                StringReader(
                    providers
                        .fileContents(layout.projectDirectory.file(keystoreFile.absolutePath))
                        .asText
                        .get(),
                ),
            )
        }
    }
val envSigningCredentials: SigningCredentials? =
    envKeystoreFile?.let { keystoreFile ->
        envKeystoreProperties?.let { properties ->
            SigningCredentials(
                storeFile =
                    keystoreFile.parentFile.resolve(
                        requireKeystoreKey(properties, "storeFile", keystoreFile),
                    ),
                storePassword = requireKeystoreKey(properties, "storePassword", keystoreFile),
                keyAlias = requireKeystoreKey(properties, "keyAlias", keystoreFile),
                keyPassword = requireKeystoreKey(properties, "keyPassword", keystoreFile),
            )
        }
    }

android {
    namespace = "fi.refineid.android"
    compileSdk {
        version =
            release(AndroidApi.TARGET) {
                minorApiLevel = AndroidApi.MINOR
            }
    }
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "fi.refineid.android"
        minSdk = AndroidApi.MINIMUM
        targetSdk = AndroidApi.TARGET
        versionCode = refineIdVersionCode
        versionName = refineIdVersionName
        buildConfigField("int", "BUILD_NUMBER", "$refineIdBuildNumber")

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            abiFilters += androidAbis
        }
    }

    signingConfigs {
        val credentials = envSigningCredentials
        if (credentials != null) {
            register("release") {
                storeFile = credentials.storeFile
                storePassword = credentials.storePassword
                keyAlias = credentials.keyAlias
                keyPassword = credentials.keyPassword
            }
        }
    }

    buildTypes {
        getByName("debug") {
            signingConfigs.findByName("release")?.let {
                signingConfig = it
            }
            buildConfigField(
                "boolean",
                featureIdenticardIdentityAsPasskeyConstant,
                featureIdenticardIdentityAsPasskeyInDevelopment.toString(),
            )
            manifestPlaceholders[featureIdenticardIdentityAsPasskeyConstant] =
                featureIdenticardIdentityAsPasskeyInDevelopment.toString()
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            signingConfig = signingConfigs.findByName("release")
            buildConfigField(
                "boolean",
                featureIdenticardIdentityAsPasskeyConstant,
                featureIdenticardIdentityAsPasskeyInRelease.toString(),
            )
            manifestPlaceholders[featureIdenticardIdentityAsPasskeyConstant] =
                featureIdenticardIdentityAsPasskeyInRelease.toString()
        }
        create("diagnostics") {
            initWith(getByName("release"))
            matchingFallbacks += listOf("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
        jniLibs {
            keepDebugSymbols += "**/libjnidispatch.so"
        }
    }

    lint {
        abortOnError = true
        checkAllWarnings = true
        checkReleaseBuilds = true
        warningsAsErrors = true
        disable +=
            setOf(
                "AndroidGradlePluginVersion",
                "GradleDependency",
                "NewerVersionAvailable",
                // JNA references desktop AWT on a code path Android never takes.
                "InvalidPackage",
                // Kotlin emits synthetic accessors by design; modern runtimes
                // make the check moot.
                "SyntheticAccessor",
                // The USB host requirement is deliberate; the product targets
                // physical Pixels, not ChromeOS.
                "UnsupportedChromeOsHardware",
                "ChromeOsAbiSupport",
            )
    }

    sourceSets {
        getByName("debug").kotlin.directories.add("src/diagnosticsShared/java")
        getByName("diagnostics").kotlin.directories.add("src/diagnosticsShared/java")
        getByName("debug").jniLibs.directories.add(
            rustDebugJniLibs.get().asFile.absolutePath,
        )
        getByName("release").jniLibs.directories.add(
            rustReleaseJniLibs.get().asFile.absolutePath,
        )
        getByName("diagnostics").jniLibs.directories.add(
            rustReleaseJniLibs.get().asFile.absolutePath,
        )
        // The RAPP shared object and its generated binding. The protocol
        // itself lives in the shared Rust repository; nothing here
        // reimplements it.
        getByName("debug").jniLibs.directories.add(
            rappDebugJniLibs.get().asFile.absolutePath,
        )
        getByName("release").jniLibs.directories.add(
            rappReleaseJniLibs.get().asFile.absolutePath,
        )
        getByName("diagnostics").jniLibs.directories.add(
            rappReleaseJniLibs.get().asFile.absolutePath,
        )
        // Document signing and verification: the core's doc-sign crate
        // behind this repository's UniFFI surface, built the same way.
        getByName("debug").jniLibs.directories.add(
            docSignDebugJniLibs.get().asFile.absolutePath,
        )
        getByName("release").jniLibs.directories.add(
            docSignReleaseJniLibs.get().asFile.absolutePath,
        )
        getByName("diagnostics").jniLibs.directories.add(
            docSignReleaseJniLibs.get().asFile.absolutePath,
        )
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
        unitTests.all { testTask ->
            testTask.jvmArgs("--enable-native-access=ALL-UNNAMED")
            testTask.systemProperty(
                "jna.library.path",
                File(cargoTargetDir.get(), "debug").absolutePath,
            )
        }
    }
}

kotlin {
    jvmToolchain(javaToolchainVersion)
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
        extraWarnings.set(true)
        // The generated RAPP binding cannot satisfy the stylistic extra
        // checks; ktlint and detekt cover style for authored sources.
        freeCompilerArgs.addAll(
            "-Xwarning-level=REDUNDANT_RETURN_UNIT_TYPE:disabled",
            "-Xwarning-level=REDUNDANT_VISIBILITY_MODIFIER:disabled",
            "-Xwarning-level=CAN_BE_VAL:disabled",
            "-Xwarning-level=CAN_BE_VAL_LATEINIT:disabled",
        )
    }
}

dependencies {
    // Compose and Activity bring lifecycle 2.9.4, whose bundled lint checks
    // the current lint API rejects (ObsoleteLintCustomCheck).
    constraints {
        implementation(libs.androidx.lifecycle.runtime)
    }
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.core)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.webkit)
    implementation(libs.androidx.credentials)
    // Credential Manager's client needs the Play services provider on Android 13
    // and earlier; lint's CredentialDependency check requires the artifact for
    // every app that depends on androidx.credentials.
    implementation(libs.androidx.credentials.play.services.auth)

    implementation(libs.okhttp)
    testImplementation(libs.okhttp.tls)
    testImplementation(libs.junit)
    testImplementation(libs.json)
    testImplementation(libs.jna)

    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.activity)
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.uiautomator)
    androidTestImplementation(libs.junit)

    debugImplementation(libs.androidx.compose.ui.tooling)
    implementation(variantOf(libs.jna) { artifactType("aar") })
    debugImplementation(libs.androidx.compose.ui.test.manifest)
}

val rustCrateDirectory =
    rootProject.layout.projectDirectory.dir("native/refineid-android-core")
val androidNdkDirectory = androidComponents.sdkComponents.ndkDirectory

// --- RAPP -----------------------------------------------------------------
//
// The Remote Authorization Proxy Protocol is implemented once, in Rust, in the
// shared `core/` submodule. Android consumes it exactly as Apple does: the
// crate is compiled for the device ABIs and a binding is generated from the
// built library, so a Kotlin peer and a Swift peer cannot drift apart in
// framing, transitions, or failure policy. Nothing in Kotlin decides protocol.

fun registerCoreCrateBuild(
    taskName: String,
    crateDirectory: Directory,
    output: Provider<Directory>,
    release: Boolean,
) = tasks.register<Exec>(taskName) {
    group = "build"
    description = "Build a shared-core native crate for Android ABIs."
    workingDir(crateDirectory)
    inputs.file(crateDirectory.file("Cargo.toml"))
    inputs.file(crateDirectory.file("Cargo.lock"))
    inputs.dir(crateDirectory.dir("src"))
    inputs.dir(coreSubmoduleCrates)
    outputs.dir(output)
    environment("ANDROID_NDK_HOME", androidNdkDirectory.get().asFile.absolutePath)
    environment("CARGO_TARGET_DIR", cargoTargetDir.get())
    val arguments =
        mutableListOf(
            "cargo",
            "ndk",
            *abiTargetArgs.toTypedArray(),
            "-P",
            AndroidApi.MINIMUM,
            "-o",
            output.get().asFile.absolutePath,
            "build",
            "--locked",
        )
    if (release) {
        arguments.add("--release")
    }
    commandLine(arguments)
}

val buildRappDebug =
    registerCoreCrateBuild("buildRappDebug", rappCrateDirectory, rappDebugJniLibs, false)
val buildRappRelease =
    registerCoreCrateBuild("buildRappRelease", rappCrateDirectory, rappReleaseJniLibs, true)
val buildDocSignDebug =
    registerCoreCrateBuild(
        "buildDocSignDebug",
        docSignCrateDirectory,
        docSignDebugJniLibs,
        false,
    )
val buildDocSignRelease =
    registerCoreCrateBuild(
        "buildDocSignRelease",
        docSignCrateDirectory,
        docSignReleaseJniLibs,
        true,
    )

val buildRustDebug =
    tasks.register<Exec>("buildRustDebug") {
        group = "build"
        description = "Build the pinned RefineID Rust bridge for debug ABIs."
        workingDir(rustCrateDirectory)
        inputs.file(rustCrateDirectory.file("Cargo.toml"))
        inputs.file(rustCrateDirectory.file("Cargo.lock"))
        inputs.dir(rustCrateDirectory.dir("src"))
        inputs.dir(coreSubmoduleCrates)
        outputs.dir(rustDebugJniLibs)
        environment(
            "ANDROID_NDK_HOME",
            androidNdkDirectory.get().asFile.absolutePath,
        )
        environment("CARGO_TARGET_DIR", cargoTargetDir.get())
        commandLine(
            "cargo",
            "ndk",
            *abiTargetArgs.toTypedArray(),
            "-P",
            AndroidApi.MINIMUM,
            "-o",
            rustDebugJniLibs.get().asFile.absolutePath,
            "build",
            "--locked",
        )
    }

val buildRustRelease =
    tasks.register<Exec>("buildRustRelease") {
        group = "build"
        description = "Build the pinned RefineID Rust bridge for release ABIs."
        workingDir(rustCrateDirectory)
        inputs.file(rustCrateDirectory.file("Cargo.toml"))
        inputs.file(rustCrateDirectory.file("Cargo.lock"))
        inputs.dir(rustCrateDirectory.dir("src"))
        inputs.dir(coreSubmoduleCrates)
        outputs.dir(rustReleaseJniLibs)
        environment(
            "ANDROID_NDK_HOME",
            androidNdkDirectory.get().asFile.absolutePath,
        )
        environment("CARGO_TARGET_DIR", cargoTargetDir.get())
        commandLine(
            "cargo",
            "ndk",
            *abiTargetArgs.toTypedArray(),
            "-P",
            AndroidApi.MINIMUM,
            "-o",
            rustReleaseJniLibs.get().asFile.absolutePath,
            "build",
            "--release",
            "--locked",
        )
    }

fun registerHostBuild(
    taskName: String,
    crateDirectory: Directory,
    hostLibrary: File,
) = tasks.register<Exec>(taskName) {
    group = "build"
    description = "Build a shared-core host library for the binding generator and JVM unit tests."
    workingDir(crateDirectory)
    inputs.file(crateDirectory.file("Cargo.toml"))
    inputs.file(crateDirectory.file("Cargo.lock"))
    inputs.dir(crateDirectory.dir("src"))
    inputs.dir(coreSubmoduleCrates)
    outputs.file(hostLibrary)
    environment("CARGO_TARGET_DIR", cargoTargetDir.get())
    commandLine(
        "cargo",
        "build",
        "--locked",
    )
}

val buildCardHostDebug =
    registerHostBuild(
        "buildCardHostDebug",
        rustCrateDirectory,
        File(cargoTargetDir.get(), "debug/" + System.mapLibraryName("refineid_android_core")),
    )

val buildRappHostDebug =
    registerHostBuild("buildRappHostDebug", rappCrateDirectory, rappHostLibrary)
val buildDocSignHostDebug =
    registerHostBuild("buildDocSignHostDebug", docSignCrateDirectory, docSignHostLibrary)

// A Kotlin binding is generated from the host library built from the same
// Cargo.lock as the device libraries, so it always matches the core revision
// they link.
abstract class GenerateBinding : Exec() {
    @get:OutputDirectory
    abstract val outputDirectory: DirectoryProperty
}

val generatePinRetryPolicy =
    tasks.register<GenerateBinding>("generatePinRetryPolicy") {
        group = "build"
        description = "Derive retry limits from the same Core revision as the card reader."
        workingDir(rustCrateDirectory)
        inputs.file(rustCrateDirectory.file("Cargo.toml"))
        inputs.file(rustCrateDirectory.file("Cargo.lock"))
        inputs.file(rustCrateDirectory.file("examples/pin_retry_policy.rs"))
        inputs.dir(coreSubmoduleCrates)
        environment("CARGO_TARGET_DIR", cargoTargetDir.get())
        val bindingDirectory = outputDirectory
        commandLine("cargo", "run", "--locked", "--example", "pin_retry_policy", "--")
        argumentProviders.add(
            CommandLineArgumentProvider { listOf(bindingDirectory.get().asFile.absolutePath) },
        )
    }

fun registerBindingGeneration(
    taskName: String,
    crateDirectory: Directory,
    hostBuild: TaskProvider<Exec>,
    hostLibrary: File,
    generator: String,
) = tasks.register<GenerateBinding>(taskName) {
    group = "build"
    description = "Generate a Kotlin binding from a shared-core host library."
    dependsOn(hostBuild)
    workingDir(crateDirectory)
    inputs.file(hostLibrary)
    inputs.file(crateDirectory.file("Cargo.lock"))
    inputs.dir(crateDirectory.dir("src"))
    inputs.dir(coreSubmoduleCrates)
    environment("CARGO_TARGET_DIR", cargoTargetDir.get())
    val bindingDirectory = outputDirectory
    doFirst { bindingDirectory.get().asFile.deleteRecursively() }
    commandLine(
        "cargo",
        "run",
        "--locked",
        "--bin",
        generator,
        "--",
        "generate",
        "--library",
        hostLibrary.absolutePath,
        "--language",
        "kotlin",
        "--no-format",
        "--out-dir",
    )
    argumentProviders.add(
        CommandLineArgumentProvider { listOf(bindingDirectory.get().asFile.absolutePath) },
    )
}

val generateRappBinding =
    registerBindingGeneration(
        "generateRappBinding",
        rappCrateDirectory,
        buildRappHostDebug,
        rappHostLibrary,
        "refineid-uniffi-bindgen-kotlin",
    )
val generateDocSignBinding =
    registerBindingGeneration(
        "generateDocSignBinding",
        docSignCrateDirectory,
        buildDocSignHostDebug,
        docSignHostLibrary,
        "refineid-doc-sign-bindgen-kotlin",
    )

androidComponents {
    onVariants { variant ->
        variant.sources.kotlin?.addGeneratedSourceDirectory(
            generatePinRetryPolicy,
            GenerateBinding::outputDirectory,
        )
        variant.sources.kotlin?.addGeneratedSourceDirectory(
            generateRappBinding,
            GenerateBinding::outputDirectory,
        )
        variant.sources.kotlin?.addGeneratedSourceDirectory(
            generateDocSignBinding,
            GenerateBinding::outputDirectory,
        )
    }
}

tasks.configureEach {
    when (name) {
        "mergeDebugJniLibFolders" -> dependsOn(buildRustDebug, buildRappDebug, buildDocSignDebug)
        "mergeReleaseJniLibFolders" -> dependsOn(buildRustRelease, buildRappRelease, buildDocSignRelease)
        "mergeDiagnosticsJniLibFolders" -> dependsOn(buildRustRelease, buildRappRelease, buildDocSignRelease)
        "testDebugUnitTest" -> dependsOn(buildRappHostDebug, buildDocSignHostDebug)
    }
}

// Keep the ordinary JVM suite's no-library failure tests intact. In a separate
// JVM, exercise the actual JNI entry point with ephemeral test certificates.
val verifyCardCertificateBridge =
    tasks.register<JavaExec>("verifyCardCertificateBridge") {
        group = "verification"
        dependsOn(buildCardHostDebug, "compileDebugUnitTestKotlin")
        classpath(tasks.named<Test>("testDebugUnitTest").map { it.classpath })
        mainClass.set("fi.refineid.android.core.CardCertificateBridgeCheck")
        jvmArgs("--enable-native-access=ALL-UNNAMED")
        systemProperty("java.library.path", File(cargoTargetDir.get(), "debug").absolutePath)
    }

// Exercise the real pixel conversions without loading JNI in the no-library tests.
val verifyPortraitPreview =
    tasks.register<JavaExec>("verifyPortraitPreview") {
        group = "verification"
        dependsOn(buildCardHostDebug, "compileDebugUnitTestKotlin")
        classpath(tasks.named<Test>("testDebugUnitTest").get().classpath)
        mainClass.set("fi.refineid.android.ui.PortraitPreviewCheck")
        jvmArgs("--enable-native-access=ALL-UNNAMED")
        systemProperty("java.library.path", File(cargoTargetDir.get(), "debug").absolutePath)
    }

tasks.named("check") { dependsOn(verifyCardCertificateBridge, verifyPortraitPreview) }
tasks.withType<Test>().configureEach {
    if (name == "testDebugUnitTest") dependsOn(verifyPortraitPreview)
}

val releaseApk =
    layout.buildDirectory.file(
        if (envSigningCredentials != null) {
            "outputs/apk/release/app-release.apk"
        } else {
            "outputs/apk/release/app-release-unsigned.apk"
        },
    )
val releaseMergedManifest =
    layout.buildDirectory.file(
        "intermediates/merged_manifest/release/processReleaseMainManifest/AndroidManifest.xml",
    )

// Android DEX format, header_item and method_id_item. Each table size
// immediately precedes its offset. Both fields are little-endian uints.
object DexLayout {
    const val HEADER_MINIMUM_SIZE = 0x70
    const val STRING_IDS_SIZE_OFFSET = 0x38
    const val TYPE_IDS_SIZE_OFFSET = 0x40
    const val METHOD_IDS_SIZE_OFFSET = 0x58
    const val METHOD_NAME_INDEX_OFFSET = Short.SIZE_BYTES + Short.SIZE_BYTES
    const val METHOD_ID_SIZE = METHOD_NAME_INDEX_OFFSET + Int.SIZE_BYTES
    const val LEB128_PAYLOAD_BITS = Byte.SIZE_BITS - 1
}

val verifyReleaseNoLogging =
    tasks.register("verifyReleaseNoLogging") {
        group = "verification"
        description = "Reject release APKs that retain logging code or trace literals."
        dependsOn("assembleRelease")
        inputs.file(releaseApk)

        doLast {
            val dexMagic = "dex\n".toByteArray(StandardCharsets.US_ASCII)
            val dexLeb128ContinuationMask = 1 shl DexLayout.LEB128_PAYLOAD_BITS
            val dexUnsignedLeb128MaximumBytes =
                (Int.SIZE_BITS + DexLayout.LEB128_PAYLOAD_BITS - 1) / DexLayout.LEB128_PAYLOAD_BITS
            val dexStringTerminator: Byte = 0

            fun ByteArray.readDexLittleEndian(
                offset: Int,
                byteCount: Int,
            ): Int {
                check(offset >= 0 && offset + byteCount <= size) {
                    "DEX integer read is outside the file"
                }
                return (0 until byteCount).fold(0) { decoded, byteIndex ->
                    decoded or
                        (
                            this[offset + byteIndex].toUByte().toInt() shl
                                (byteIndex * Byte.SIZE_BITS)
                        )
                }
            }

            fun ByteArray.readDexUnsignedShort(offset: Int): Int = readDexLittleEndian(offset, Short.SIZE_BYTES)

            fun ByteArray.readDexInt(offset: Int): Int = readDexLittleEndian(offset, Int.SIZE_BYTES)

            fun ByteArray.skipDexUnsignedLeb128(offset: Int): Int {
                var cursor = offset
                repeat(dexUnsignedLeb128MaximumBytes) {
                    check(cursor in indices) {
                        "DEX ULEB128 is truncated"
                    }
                    val value = this[cursor].toUByte().toInt()
                    cursor += Byte.SIZE_BYTES
                    if (value and dexLeb128ContinuationMask == 0) {
                        return cursor
                    }
                }
                error("DEX ULEB128 exceeds its maximum encoded length")
            }

            fun ByteArray.readDexString(
                stringIdsOffset: Int,
                stringIdsSize: Int,
                index: Int,
            ): String {
                check(index in 0 until stringIdsSize) {
                    "DEX string index is outside the string table"
                }
                val dataOffset = readDexInt(stringIdsOffset + index * Int.SIZE_BYTES)
                val stringStart = skipDexUnsignedLeb128(dataOffset)
                var stringEnd = stringStart
                while (true) {
                    check(stringEnd in indices) {
                        "DEX string is unterminated"
                    }
                    if (this[stringEnd] == dexStringTerminator) {
                        break
                    }
                    stringEnd += 1
                }
                return String(
                    this,
                    stringStart,
                    stringEnd - stringStart,
                    StandardCharsets.UTF_8,
                )
            }

            fun ByteArray.forEachDexMethodReference(action: (String, () -> String) -> Unit) {
                check(
                    size >= DexLayout.HEADER_MINIMUM_SIZE &&
                        copyOfRange(0, dexMagic.size).contentEquals(dexMagic),
                ) {
                    "release APK contains a malformed DEX file"
                }
                val stringIdsSize = readDexInt(DexLayout.STRING_IDS_SIZE_OFFSET)
                val stringIdsOffset = readDexInt(DexLayout.STRING_IDS_SIZE_OFFSET + Int.SIZE_BYTES)
                val typeIdsSize = readDexInt(DexLayout.TYPE_IDS_SIZE_OFFSET)
                val typeIdsOffset = readDexInt(DexLayout.TYPE_IDS_SIZE_OFFSET + Int.SIZE_BYTES)
                val methodIdsSize = readDexInt(DexLayout.METHOD_IDS_SIZE_OFFSET)
                val methodIdsOffset = readDexInt(DexLayout.METHOD_IDS_SIZE_OFFSET + Int.SIZE_BYTES)
                check(stringIdsSize >= 0 && typeIdsSize >= 0 && methodIdsSize >= 0) {
                    "release APK contains negative DEX table sizes"
                }

                val stringCache = arrayOfNulls<String>(stringIdsSize)

                fun getDexString(index: Int): String {
                    val cached = stringCache[index]
                    if (cached != null) {
                        return cached
                    }
                    val decoded = readDexString(stringIdsOffset, stringIdsSize, index)
                    stringCache[index] = decoded
                    return decoded
                }

                repeat(methodIdsSize) { methodIndex ->
                    val methodOffset = methodIdsOffset + methodIndex * DexLayout.METHOD_ID_SIZE
                    val classIndex =
                        readDexUnsignedShort(methodOffset)
                    check(classIndex in 0 until typeIdsSize) {
                        "DEX method class index is outside the type table"
                    }
                    val descriptorIndex =
                        readDexInt(typeIdsOffset + classIndex * Int.SIZE_BYTES)
                    val nameIndex = readDexInt(methodOffset + DexLayout.METHOD_NAME_INDEX_OFFSET)
                    action(getDexString(descriptorIndex)) {
                        getDexString(nameIndex)
                    }
                }
            }

            val forbiddenLiterals =
                listOf(
                    "app:activity",
                    "native:",
                    "usb:",
                    "nfc:",
                    "ccid:",
                    "card:public",
                    "card:credential",
                    "authentication:",
                    "qualified-pdf:",
                    "rapp:",
                    "DiagnosticsDumpReceiver",
                    "Lfi/refineid/android/diagnostics/AppTrace;",
                    "Lfi/refineid/android/diagnostics/DiagnosticsDumpReceiver;",
                    "Lfi/refineid/android/diagnostics/DevErrorLog;",
                    "RefineIDErrors",
                )
            val forbiddenMethods: Map<String, Set<String>?> =
                mapOf(
                    "Landroid/util/Log;" to null,
                    "Ljava/io/PrintStream;" to
                        setOf(
                            "print",
                            "println",
                            "printf",
                            "format",
                            "append",
                            "write",
                            "flush",
                        ),
                    "Ljava/util/logging/Logger;" to
                        setOf(
                            "log",
                            "logp",
                            "logrb",
                            "severe",
                            "warning",
                            "info",
                            "config",
                            "fine",
                            "finer",
                            "finest",
                            "entering",
                            "exiting",
                            "throwing",
                        ),
                    "Landroid/os/Trace;" to
                        setOf(
                            "beginSection",
                            "endSection",
                            "beginAsyncSection",
                            "endAsyncSection",
                            "setCounter",
                            "traceBegin",
                            "traceEnd",
                            "asyncTraceBegin",
                            "asyncTraceEnd",
                            "traceCounter",
                        ),
                    "Landroidx/tracing/Trace;" to null,
                    "Lkotlin/io/ConsoleKt;" to setOf("print", "println"),
                    "Lorg/slf4j/Logger;" to null,
                    "Ltimber/log/Timber;" to null,
                )
            ZipFile(inputs.files.singleFile).use { apk ->
                val dexEntries =
                    apk
                        .entries()
                        .asSequence()
                        .filter { entry ->
                            entry.name.startsWith("classes") && entry.name.endsWith(".dex")
                        }.toList()
                check(dexEntries.isNotEmpty()) {
                    "release APK contains no DEX files"
                }
                dexEntries.forEach { entry ->
                    val dexBytes =
                        apk.getInputStream(entry).use { input ->
                            input.readBytes()
                        }
                    val dexText =
                        dexBytes.toString(Charsets.ISO_8859_1)
                    forbiddenLiterals.forEach { literal ->
                        check(!dexText.contains(literal)) {
                            "release APK retains forbidden logging material: " + literal
                        }
                    }
                    dexBytes.forEachDexMethodReference { owner, method ->
                        if (owner !in forbiddenMethods) {
                            return@forEachDexMethodReference
                        }
                        val forbiddenNames = forbiddenMethods[owner]
                        val methodName = method()
                        check(forbiddenNames != null && methodName !in forbiddenNames) {
                            "release APK retains an output method: " + owner + methodName
                        }
                    }
                }
            }
        }
    }

val debugTraceSource =
    layout.projectDirectory.file("src/diagnosticsShared/java/fi/refineid/android/diagnostics/AppTrace.kt")
val verifyDebugTraceParameters =
    tasks.register("verifyDebugTraceParameters") {
        group = "verification"
        description = "Reject debug trace functions that take a name, address or identifier."
        inputs.file(debugTraceSource)

        doLast {
            val functionSignature = Regex("""fun\s+(\w+)\s*\(([^)]*)\)""")
            val parameterName = Regex("""(\w+)\s*:""")
            val identifierVocabulary =
                Regex(
                    """[Nn]ame|[Aa]ddress|[Rr]emote|[Hh]ost|[Pp]eer|[Ss]erial|[Ss]ubject|[Ii]ssued|[Uu]rl|[Ll]abel|""" +
                        """[Mm]odel|[Uu]id|Id(?![a-z])|^id(?![a-z])""",
                )
            // USB vendor and product ids of the reader model.
            val readerModelParameters = setOf("vendorId", "productId")
            val offenders =
                functionSignature
                    .findAll(inputs.files.singleFile.readText())
                    .flatMap { signature ->
                        parameterName
                            .findAll(signature.groupValues[2])
                            .map { it.groupValues[1] }
                            .filter { it !in readerModelParameters && identifierVocabulary.containsMatchIn(it) }
                            .map { signature.groupValues[1] + "(" + it + ")" }
                    }.toList()
            check(offenders.isEmpty()) {
                "debug trace functions take a name, address or identifier: " + offenders.joinToString()
            }
        }
    }

val releaseNetworkSecurityConfig =
    layout.projectDirectory.file("src/main/res/xml/network_security_config.xml")
val verifyReleaseNetworkIsolation =
    tasks.register("verifyReleaseNetworkIsolation") {
        group = "verification"
        description = "Require the release manifest and network security config to disable global cleartext traffic."
        dependsOn("processReleaseMainManifest")
        inputs.file(releaseMergedManifest)
        inputs.file(releaseNetworkSecurityConfig)
        val manifestFile = releaseMergedManifest
        val networkConfigFile = releaseNetworkSecurityConfig

        doLast {
            val cleartextDisabledAttribute = "android:usesCleartextTraffic=\"false\""
            val manifest = manifestFile.get().asFile.readText()
            check(manifest.contains(cleartextDisabledAttribute)) {
                "release manifest must explicitly disable cleartext traffic"
            }
            val networkConfig = networkConfigFile.asFile.readText()
            check(networkConfig.contains("<base-config cleartextTrafficPermitted=\"false\">")) {
                "release network_security_config.xml must explicitly disable global cleartext traffic"
            }
        }
    }

val verifyReleaseFeatureGates =
    tasks.register("verifyReleaseFeatureGates") {
        group = "verification"
        description = "Require the release manifest to agree with the card-passkey feature gate."
        dependsOn("processReleaseMainManifest")
        inputs.file(releaseMergedManifest)
        inputs.property("gateEnabled", featureIdenticardIdentityAsPasskeyInRelease)
        inputs.property("gatedComponents", featureIdenticardIdentityAsPasskeyComponents)
        // Task actions capture these values; the configuration cache forbids
        // reading the script's objects from inside a task.
        val gatedComponents = featureIdenticardIdentityAsPasskeyComponents
        val gateEnabled = featureIdenticardIdentityAsPasskeyInRelease
        val androidNamespace = "http://schemas.android.com/apk/res/android"
        val gatedElementNames = listOf("service", "activity")

        doLast {
            val manifestFactory = DocumentBuilderFactory.newInstance()
            manifestFactory.isNamespaceAware = true
            manifestFactory.setFeature(
                "http://apache.org/xml/features/disallow-doctype-decl",
                true,
            )
            val manifest = manifestFactory.newDocumentBuilder().parse(inputs.files.singleFile)
            gatedComponents.forEach { component ->
                val declarations =
                    gatedElementNames.flatMap { elementName ->
                        val nodes = manifest.getElementsByTagName(elementName)
                        (0 until nodes.length)
                            .map { index -> nodes.item(index) as Element }
                            .filter { element ->
                                element.getAttributeNS(androidNamespace, "name") == component
                            }
                    }
                check(declarations.isNotEmpty()) {
                    "release manifest does not declare $component"
                }
                declarations.forEach { element ->
                    val enabled = element.getAttributeNS(androidNamespace, "enabled")
                    check(enabled == "true" || enabled == "false") {
                        "release manifest does not declare $component enabled or disabled literally"
                    }
                    check((enabled == "true") == gateEnabled) {
                        if (gateEnabled) {
                            "$component is gated on but the release manifest disables it"
                        } else {
                            "$component is gated off but the release manifest enables it"
                        }
                    }
                }
            }
        }
    }

val verifyReleaseAbis =
    tasks.register("verifyReleaseAbis") {
        group = "verification"
        description = "Require identical native libraries for every supported ABI."
        dependsOn("assembleRelease")
        inputs.file(releaseApk)
        // Local copy: task actions cannot capture script object
        // references under the configuration cache.
        val requiredAbis = androidAbis

        doLast {
            check(requiredAbis.isNotEmpty()) {
                "supported ABI list must not be empty"
            }
            val nativeLibraryPrefix = "lib/"
            val sharedObjectSuffix = ".so"
            val librariesByAbi = mutableMapOf<String, MutableSet<String>>()
            ZipFile(inputs.files.singleFile).use { apk ->
                apk.entries().asSequence().forEach { entry ->
                    val isNativeLibrary =
                        entry.name.startsWith(nativeLibraryPrefix) &&
                            entry.name.endsWith(sharedObjectSuffix)
                    if (isNativeLibrary) {
                        val segments = entry.name.removePrefix(nativeLibraryPrefix).split("/")
                        check(segments.size == 2 && segments.none { it.isBlank() }) {
                            "release APK has a malformed native library entry: " + entry.name
                        }
                        check(entry.size > 0) {
                            "release APK has an empty native library: " + entry.name
                        }
                        val (abi, library) = segments
                        librariesByAbi.getOrPut(abi) { mutableSetOf() }.add(library)
                    }
                }
            }
            val essentialLibraries =
                setOf(
                    "librefineid_android_core.so",
                    "librefineid_rapp.so",
                    "librefineid_doc_sign_android.so",
                    "libjnidispatch.so",
                )
            requiredAbis.forEach { abi ->
                val missing = essentialLibraries - librariesByAbi[abi].orEmpty()
                check(missing.isEmpty()) {
                    "release APK is missing native libraries for $abi: $missing"
                }
            }
            check(librariesByAbi.keys == requiredAbis.toSet()) {
                "release APK has unexpected ABIs: expected $requiredAbis, found ${librariesByAbi.keys}"
            }
            val referenceLibraries = librariesByAbi.getValue(requiredAbis.first())
            librariesByAbi.forEach { (abi, libraries) ->
                check(libraries == referenceLibraries) {
                    "release APK native libraries differ between ${requiredAbis.first()} and $abi"
                }
            }
        }
    }

tasks.named("check").configure {
    dependsOn(
        verifyDebugTraceParameters,
        verifyReleaseNoLogging,
        verifyReleaseNetworkIsolation,
        verifyReleaseAbis,
        verifyReleaseFeatureGates,
    )
    // Instrumented tests run on a device; check compiles them and the diagnostics buildType.
    dependsOn("compileDebugAndroidTestKotlin", "compileDiagnosticsKotlin")
}

play {
    enabled.set(playProperties != null)
    if (playProperties != null) {
        serviceAccountCredentials.set(
            rootProject.file(playProperties.getProperty("serviceAccountCredentials")),
        )
    }
}
