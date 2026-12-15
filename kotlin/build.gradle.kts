plugins {
    kotlin("jvm") version "2.3.20"
    application
}

repositories {
    mavenCentral()
}

dependencies {
    implementation("xyz.audren:audren-sdk-kotlin:1.0.0")
}

kotlin {
    jvmToolchain(21)
}

application {
    mainClass.set("QuickstartKt")
    val ffiLibDir = file("../../audren/target/release").canonicalPath
    applicationDefaultJvmArgs = listOf("-Djna.library.path=$ffiLibDir")
}
