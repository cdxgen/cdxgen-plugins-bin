package io.cdxgen.kosi.project

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals

/** The modules a Gradle build has, and which of them are made for others to use. */
class GradleDiscoveryTest {

    private fun modules(vararg files: Pair<String, String>): List<DiscoveredModule> {
        val root: Path = Files.createTempDirectory("kosi-gradle")
        for ((path, text) in files) {
            val file = root.resolve(path)
            Files.createDirectories(file.parent)
            Files.writeString(file, text)
        }
        return ProjectDiscovery.discover(root).modules
    }

    private fun paths(settings: String, name: String = "settings.gradle.kts"): Set<String> = modules(
        name to settings,
        *listOf("app", "core", "libs/data", "moved/web", "old").map { "$it/build.gradle.kts" to "plugins { kotlin(\"jvm\") }" }.toTypedArray(),
    ).mapTo(sortedSetOf()) { it.modulePath } - "."

    @Test
    fun everyFormOfIncludeNamesModules() {
        val expected = setOf("app", "core", "libs/data")
        assertEquals(expected, paths("include(\":app\", \":core\")\ninclude(\":libs:data\") // include(\":old\")\n"))
        assertEquals(expected, paths("include(\n    \":app\",\n    \":core\",\n    \":libs:data\",\n)\n/* include(\":old\") */\n"))
        assertEquals(expected, paths("include ':app', ':core',\n  ':libs:data'\n", "settings.gradle"))
        assertEquals(expected, paths("include 'app', 'core'\ninclude \"libs:data\"\n", "settings.gradle"))
        assertEquals(setOf("moved/web"), paths("include(\":web\")\nproject(\":web\").projectDir = file(\"moved/web\")\n"))
    }

    private fun published(build: String, root: String = "", catalog: String = ""): Boolean? = modules(
        "settings.gradle.kts" to "include(\":m\")", "build.gradle.kts" to root, "gradle/libs.versions.toml" to catalog, "m/build.gradle.kts" to build,
    ).single { it.modulePath == "m" }.published

    @Test
    fun aModuleIsPublishedWhenTheBuildSaysSo() {
        for (build in listOf(
            "plugins { `maven-publish` }", "plugins { id(\"maven-publish\") }", "plugins { `java-library`; kotlin(\"jvm\") }", "apply plugin: 'com.android.library'",
            "publishing {\n publications {}\n}", "plugins {\n id 'java-library'\n}",
        )) assertEquals(true, published(build), build)
        for (build in listOf("plugins { application }", "plugins { id(\"com.android.application\") }", "apply plugin: 'application'", "plugins {\n id 'war'\n}")) assertEquals(false, published(build), build)
        for (build in listOf("plugins { kotlin(\"jvm\") }", "// plugins { `maven-publish` }", "plugins { id(\"maven-publish\") apply false }", "")) assertEquals(null, published(build), build)
        assertEquals(true, published("", root = "subprojects {\n apply(plugin = \"maven-publish\")\n}"))
        assertEquals(false, published("plugins { alias(libs.plugins.android.app) }", catalog = "[plugins]\nandroid-app = { id = \"com.android.application\", version = \"8\" }\n"))
    }

    @Test
    fun aMavenModuleIsPublishedWhenItsPomSaysSo() {
        fun of(body: String) = modules("pom.xml" to "<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version>$body</project>").single().published
        assertEquals(null, of(""))
        assertEquals(null, of("<packaging>jar</packaging>"))
        assertEquals(false, of("<packaging>war</packaging>"))
        assertEquals(false, of("<properties><maven.deploy.skip>true</maven.deploy.skip></properties>"))
        assertEquals(true, of("<distributionManagement><repository><id>r</id></repository></distributionManagement>"))
    }
}
