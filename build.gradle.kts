import java.io.File

buildscript {
    configurations.all {
        exclude(group = "org.jdom", module = "jdom2")
        resolutionStrategy {
            force(
                "org.bitbucket.b_c:jose4j:0.9.6",
                "com.google.guava:guava:33.8.0-jre",
                "org.apache.httpcomponents:httpclient:4.5.14",
                "org.apache.commons:commons-lang3:3.20.0",
                "org.bouncycastle:bcprov-jdk18on:1.85.2",
                "org.bouncycastle:bcpkix-jdk18on:1.85",
                "org.bouncycastle:bcutil-jdk18on:1.85",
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
            force(
                "com.google.guava:guava:33.8.0-jre",
                "org.apache.httpcomponents:httpclient:4.5.14",
                "org.apache.commons:commons-lang3:3.20.0",
                "org.bouncycastle:bcprov-jdk18on:1.85.2",
                "org.bouncycastle:bcpkix-jdk18on:1.85",
                "org.bouncycastle:bcutil-jdk18on:1.85",
            )
            eachDependency {
                if (requested.group == "io.netty" && !requested.name.startsWith("netty-bom")) {
                    useVersion("4.1.138.Final")
                    because("Fix Dependabot security vulnerabilities")
                }
            }
        }
    }
}

detekt {
    buildUponDefaultConfig = true
    config.setFrom(files("config/detekt/detekt.yml"))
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
