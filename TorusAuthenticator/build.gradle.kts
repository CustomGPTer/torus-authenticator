// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
plugins { base }

val bundledGradle = gradle.gradleHomeDir ?: error("A complete Gradle installation is required.")

tasks.register<Exec>("assembleRelease") {
    group = "build"
    description = "Compile, package, sign and verify the release APK."
    workingDir = rootDir
    environment("TORUS_GRADLE_LIB", bundledGradle.resolve("lib").absolutePath)
    commandLine("bash", "tools/build.sh", "release")
}

tasks.register<Exec>("test") {
    group = "verification"
    description = "Run the OTP standards, import and backup tests on the JVM."
    workingDir = rootDir
    environment("TORUS_GRADLE_LIB", bundledGradle.resolve("lib").absolutePath)
    commandLine("bash", "tools/build.sh", "test")
}

tasks.named("assemble") { dependsOn("assembleRelease") }
tasks.named("check") { dependsOn("test") }
