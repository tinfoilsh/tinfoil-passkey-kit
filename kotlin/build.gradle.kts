import groovy.json.JsonSlurper
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.5.0"
    `java-library`
    `maven-publish`
}

// JitPack republishes the jar as com.github.tinfoilsh:tinfoil-passkey-kit:<tag>,
// so this group only matters for a Maven Central publication.
group = "sh.tinfoil"
// The repository has one version, shared with the npm and Swift packages.
version = (JsonSlurper().parse(file("../package.json")) as Map<*, *>)["version"] as String

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("com.google.code.gson:gson:2.13.2")
    testImplementation(kotlin("test"))
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

// Built with JDK 21 against JDK 17's API, so the library uses nothing newer
// than what Android and older JVMs provide.
java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
    withSourcesJar()
}

kotlin {
    explicitApi()
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        freeCompilerArgs.add("-Xjdk-release=17")
        allWarningsAsErrors.set(true)
    }
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])
            pom {
                name.set("passkey-kit")
                description.set("Wraps 32-byte keys with keys derived from WebAuthn PRF output")
                url.set("https://github.com/tinfoilsh/tinfoil-passkey-kit")
                licenses {
                    license {
                        name.set("Apache-2.0")
                        url.set("https://github.com/tinfoilsh/tinfoil-passkey-kit/blob/main/LICENSE")
                    }
                }
                scm { url.set("https://github.com/tinfoilsh/tinfoil-passkey-kit") }
            }
        }
    }
}

tasks.test {
    useJUnitPlatform()
    val fixtures = file("../Fixtures/interop.json")
    val pinLockFixtures = file("../Fixtures/pin-lock-interop.json")
    inputs.file(fixtures)
    inputs.file(pinLockFixtures)
    systemProperty("passkeykit.interopFixtures", fixtures.absolutePath)
    systemProperty("passkeykit.pinLockFixtures", pinLockFixtures.absolutePath)
}

// Two clean builds of the same commit produce byte-identical jars, so the jar
// JitPack serves can be compared with a local build.
tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    filePermissions { unix("rw-r--r--") }
    dirPermissions { unix("rwxr-xr-x") }
}
