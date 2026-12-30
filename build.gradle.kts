// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

import java.io.File

buildscript {
    configurations.all {
        // Exclude unused org.jdom:jdom2 from AGP tooling (non-SPDX license, GHSA-2363-cqg2-863c).
        exclude(group = "org.jdom", module = "jdom2")
        resolutionStrategy {
            // Temporary security floors for buildscript transitive dependencies
            // where upstream AGP 9.5.3 still resolves older vulnerable versions.
            // Tracked by Dependabot (no ignore rules); remove each entry once AGP catches up.
            force(
                // AGP bundletool requests 0.9.5 (GHSA-4hvw-gqff-whph, fixed in 0.9.6).
                "org.bitbucket.b_c:jose4j:0.9.7",
                // AGP requests 33.4.0-jre (deserialization memory DoS, fixed in 33.7.2-jre).
                "com.google.guava:guava:33.8.0-jre",
                // AGP commons-compress requests 3.16.0 (GHSA-2p77-27g7-7q7q, fixed in 3.18.0).
                "org.apache.commons:commons-lang3:3.22.0",
                // AGP requests 1.80.2 (GHSA-359f-vgm6-3c58, GHSA-2c9v-76w2-v4f4, GHSA-6x55-6677-2qwm; fixed in 1.84).
                "org.bouncycastle:bcprov-jdk18on:1.87",
                "org.bouncycastle:bcpkix-jdk18on:1.87",
                "org.bouncycastle:bcutil-jdk18on:1.87",
            )
        }
    }
}

plugins {
    base
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.detekt)
    alias(libs.plugins.play.publisher) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.spotless)
}

allprojects {
    configurations.matching { !it.name.contains("detekt", ignoreCase = true) }.all {
        resolutionStrategy {
            // Temporary security floors for androidLintTool transitive dependencies
            // where AGP 9.5.3 lint tooling still resolves older vulnerable versions
            // (none of these enter the app runtime classpath).
            force(
                // AGP lint requests 33.4.0-jre (deserialization memory DoS, fixed in 33.7.2-jre).
                "com.google.guava:guava:33.8.0-jre",
                // AGP sdklib/httpmime requests 4.5.6 (GHSA-22w5-v7mv-f7r2, fixed in 4.5.13).
                "org.apache.httpcomponents:httpclient:4.5.14",
                // AGP commons-compress requests 3.16.0 (GHSA-2p77-27g7-7q7q, fixed in 3.18.0).
                "org.apache.commons:commons-lang3:3.22.0",
                // AGP requests 1.80.2 (GHSA-359f-vgm6-3c58, GHSA-2c9v-76w2-v4f4, GHSA-6x55-6677-2qwm; fixed in 1.84).
                "org.bouncycastle:bcprov-jdk18on:1.87",
                "org.bouncycastle:bcpkix-jdk18on:1.87",
                "org.bouncycastle:bcutil-jdk18on:1.87",
            )
        }
    }
}

detekt {
    buildUponDefaultConfig = true
    config.setFrom(files("config/detekt/detekt.yml", "config/detekt/numbers.yml"))
    basePath.set(layout.projectDirectory)
    source.setFrom(
        files(
            "build.gradle.kts",
            "settings.gradle.kts",
            "app/build.gradle.kts",
        ),
    )
}

spotless {
    kotlin {
        target("app/src/**/*.kt")
        ktlint(libs.versions.ktlint.get())
    }
    kotlinGradle {
        target("build.gradle.kts", "settings.gradle.kts", "app/build.gradle.kts")
        ktlint(libs.versions.ktlint.get())
    }
}

val rustCrateDirectory = layout.projectDirectory.dir("native/refineid-android-core")
val rappCrateDirectory = layout.projectDirectory.dir("native/refineid-rapp-android")
val docSignCrateDirectory = layout.projectDirectory.dir("native/refineid-doc-sign-android")
val cargoTargetDir =
    providers
        .environmentVariable("CARGO_TARGET_DIR")
        .orElse(File(System.getProperty("java.io.tmpdir"), "refineid-android-cargo-target").absolutePath)

val repositoryShellScripts =
    listOf(
        "git/hook/commit-msg",
        "git/hook/pre-commit",
        "git/hook/pre-push",
        "tools/dss-gate.sh",
        "tools/install-hooks.sh",
        "tools/update-core.sh",
        "tools/verify-commit.sh",
        "tools/verify-push.sh",
        "Scripts/agent-housekeeping.sh",
        "Scripts/audit-dependencies.sh",
        "Scripts/bootstrap-macos.sh",
        "Scripts/build-release-apk.sh",
        "Scripts/gradle-environment.sh",
        "Scripts/install-device.sh",
        "Scripts/install-hooks.sh",
        "Scripts/release-play-store.sh",
        "Scripts/sign-release-bundle.sh",
        "Scripts/stamp-version.sh",
        "Scripts/verify-commit.sh",
        "Scripts/verify-push.sh",
    )

val rustFormatCheck =
    tasks.register<Exec>("rustFormatCheck") {
        group = "verification"
        description = "Check Rust formatting."
        workingDir(rustCrateDirectory)
        commandLine("cargo", "fmt", "--check")
    }

val rustTest =
    tasks.register<Exec>("rustTest") {
        group = "verification"
        description = "Run locked Rust tests."
        dependsOn(rustFormatCheck)
        workingDir(rustCrateDirectory)
        environment("CARGO_TARGET_DIR", cargoTargetDir.get())
        commandLine("cargo", "test", "--locked")
    }

val rustClippy =
    tasks.register<Exec>("rustClippy") {
        group = "verification"
        description = "Run Clippy for every Rust target with warnings denied."
        dependsOn(rustTest)
        workingDir(rustCrateDirectory)
        environment("CARGO_TARGET_DIR", cargoTargetDir.get())
        commandLine("cargo", "clippy", "--all-targets", "--locked", "--", "-D", "warnings")
    }

val rappRustFormatCheck =
    tasks.register<Exec>("rappRustFormatCheck") {
        group = "verification"
        description = "Check Rust formatting of the RAPP bridge crate."
        workingDir(rappCrateDirectory)
        commandLine("cargo", "fmt", "--check")
    }

val rappRustTest =
    tasks.register<Exec>("rappRustTest") {
        group = "verification"
        description = "Run locked Rust tests for the RAPP bridge crate."
        dependsOn(rappRustFormatCheck)
        workingDir(rappCrateDirectory)
        environment("CARGO_TARGET_DIR", cargoTargetDir.get())
        commandLine("cargo", "test", "--locked")
    }

val rappRustClippy =
    tasks.register<Exec>("rappRustClippy") {
        group = "verification"
        description = "Run Clippy for the RAPP bridge crate with warnings denied."
        dependsOn(rappRustTest)
        workingDir(rappCrateDirectory)
        environment("CARGO_TARGET_DIR", cargoTargetDir.get())
        commandLine("cargo", "clippy", "--all-targets", "--locked", "--", "-D", "warnings")
    }

val docSignRustFormatCheck =
    tasks.register<Exec>("docSignRustFormatCheck") {
        group = "verification"
        description = "Check Rust formatting of the document signing crate."
        workingDir(docSignCrateDirectory)
        commandLine("cargo", "fmt", "--check")
    }

val docSignRustTest =
    tasks.register<Exec>("docSignRustTest") {
        group = "verification"
        description = "Run the document signing crate's locked Rust tests."
        dependsOn(docSignRustFormatCheck)
        workingDir(docSignCrateDirectory)
        environment("CARGO_TARGET_DIR", cargoTargetDir.get())
        commandLine("cargo", "test", "--locked")
    }

val docSignRustClippy =
    tasks.register<Exec>("docSignRustClippy") {
        group = "verification"
        description = "Run Clippy for the document signing crate with warnings denied."
        dependsOn(docSignRustTest)
        workingDir(docSignCrateDirectory)
        environment("CARGO_TARGET_DIR", cargoTargetDir.get())
        commandLine("cargo", "clippy", "--all-targets", "--locked", "--", "-D", "warnings")
    }

val shellCheck =
    tasks.register<Exec>("shellCheck") {
        group = "verification"
        description = "Run ShellCheck for repository shell scripts."
        inputs.files(repositoryShellScripts)
        commandLine("shellcheck", "--shell=bash", *repositoryShellScripts.toTypedArray())
    }

tasks.named("check") {
    dependsOn(":app:check", rustClippy, rappRustClippy, docSignRustClippy, shellCheck)
}
