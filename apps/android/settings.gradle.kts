pluginManagement {
    repositories { google(); mavenCentral(); gradlePluginPortal() }
}
dependencyResolutionManagement {
    repositories { google(); mavenCentral() }
}
check(gradle.gradleVersion == "8.11.1") { "Use Gradle 8.11.1 (see apps/android/README.md)" }
rootProject.name = "Segue"
