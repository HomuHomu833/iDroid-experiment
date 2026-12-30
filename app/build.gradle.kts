// SPDX-License-Identifier: GPL-3.0-or-later

import com.android.build.api.artifact.ScopedArtifact
import com.android.build.api.variant.ScopedArtifacts
import java.util.Properties

plugins {
    id("com.android.application")
}

// What scripts/build-apk.sh prepares: lib/, assets/ and the version it takes from git. A build
// from an IDE packs what the script last put there.
val prepared = rootDir.resolve("build/apk")
val version = Properties().apply {
    providers.fileContents(layout.file(provider { prepared.resolve("version.properties") })).asText.orNull
        ?.let { load(it.reader()) }
}

// app/build would be in the sources; everything built is in build/.
layout.buildDirectory = rootDir.resolve("build/gradle/app")

android {
    namespace = "dev.idroid.panel"
    compileSdk = 37
    enableKotlin = false

    defaultConfig {
        applicationId = "dev.idroid.panel"
        minSdk = 26
        targetSdk = 37
        versionName = version.getProperty("name", "0.0-unknown")
        versionCode = version.getProperty("code", "1").toInt()
    }

    sourceSets.named("main") {
        manifest.srcFile("AndroidManifest.xml")
        java.directories.add("src")
        res.directories.add("res")
        assets.directories.add("$prepared/assets")
        jniLibs.directories.add("$prepared/lib")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }

    // One signing key for every build, so a new build installs over the last one.
    signingConfigs.named("debug") {
        storeFile = rootDir.resolve("build/debug.keystore")
        storePassword = "android"
        keyAlias = "debug"
        keyPassword = "android"
        enableV1Signing = true
        enableV2Signing = true
        enableV3Signing = true
    }

    // What scripts/build-apk.sh makes and CI publishes. "debug" is for an IDE: it packs faster and
    // compresses less.
    buildTypes.named("release") {
        signingConfig = signingConfigs["debug"]
        vcsInfo.include = false
    }
    // Only the check that app/lint.xml describes.
    lint {
        checkOnly += "NewApi"
        fatal += "NewApi"
        lintConfig = file("lint.xml")
    }
    dependenciesInfo {
        includeInApk = false
    }

    // aapt's own pattern drops directories whose names begin with "_", which the _CodeSignature
    // of every iOS bundle in the assets is.
    androidResources.ignoreAssetsPattern = "!.DS_Store"

    packaging {
        jniLibs {
            // Unpacked at the install: ikernel and others are programs named as libraries.
            useLegacyPackaging = true
            // As scripts/build-apk.sh stripped them: ikernel keeps its symbols.
            keepDebugSymbols += "**/*.so"
        }
    }
}

dependencies {
    compileOnly(project(":hidden-api"))
    implementation(fileTree("libs/runtime") { include("*.jar") })
}

// The app's classes in build/apk/classes, for the tests that run them on a computer
// (.github/workflows/apk.yml).
abstract class HostClasses : DefaultTask() {
    @get:Classpath
    abstract val jars: ListProperty<RegularFile>

    @get:Classpath
    abstract val directories: ListProperty<Directory>

    @get:OutputDirectory
    abstract val classes: DirectoryProperty

    @get:Inject
    abstract val files: FileSystemOperations

    @get:Inject
    abstract val archives: ArchiveOperations

    @TaskAction
    fun copy() {
        files.sync {
            from(directories)
            from(jars.map { all -> all.map { archives.zipTree(it) } })
            into(classes)
        }
    }
}

androidComponents.onVariants(androidComponents.selector().withBuildType("release")) { variant ->
    val hostClasses = tasks.register<HostClasses>("hostClasses") {
        classes = prepared.resolve("classes")
    }
    variant.artifacts.forScope(ScopedArtifacts.Scope.PROJECT).use(hostClasses)
        .toGet(ScopedArtifact.CLASSES, HostClasses::jars, HostClasses::directories)
}
