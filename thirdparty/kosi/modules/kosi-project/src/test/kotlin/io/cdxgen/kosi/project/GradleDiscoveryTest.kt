package io.cdxgen.kosi.project

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.assertTrue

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

    /** Each of these builds publishes the application `app`, or may do so. */
    @Test
    fun anApplicationIsNotPublishedOnlyWhenTheWholeBuildIsKnown() {
        val app = "plugins { application }"
        val plugin = "plugins { `maven-publish` }"
        val layouts = mapOf(
            "a block for all modules" to listOf("build.gradle.kts" to "subprojects { apply(plugin = \"maven-publish\") }"),
            "a loop over the modules" to listOf("build.gradle.kts" to "subprojects.forEach { p -> p.apply(plugin = \"maven-publish\") }"),
            "some of the modules" to listOf("build.gradle.kts" to "configure(subprojects.filter { it.name != \"x\" }) { apply(plugin = \"maven-publish\") }"),
            "one module from the root" to listOf("build.gradle.kts" to "project(\":app\") { apply(plugin = \"maven-publish\") }"),
            "a hook of the settings" to listOf("settings.gradle.kts" to "include(\":app\")\ngradle.beforeProject { plugins.apply(\"maven-publish\") }"),
            "a plugin of the settings" to listOf("settings.gradle.kts" to "plugins { id(\"my.settings\") }\ninclude(\":app\")"),
            "a plugin of buildSrc" to listOf("buildSrc/src/main/kotlin/my.pub.gradle.kts" to plugin, "app/build.gradle.kts" to "plugins { application; id(\"my.pub\") }"),
            "a plugin of an included build" to listOf(
                "settings.gradle.kts" to "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app\")", "app/build.gradle.kts" to "plugins {\n application\n id(\"my.pub\")\n}",
            ),
            "a plugin by its accessor" to listOf("app/build.gradle.kts" to "plugins {\n application\n `my-pub`\n}"),
            "a script" to listOf("app/build.gradle.kts" to "$app\napply(from = \"../gradle/publish.gradle\")"),
            "a script in Groovy" to listOf("app/build.gradle.kts" to "apply plugin: 'application'\napply from: '../other.gradle'"),
            "a plugin class" to listOf("app/build.gradle.kts" to "$app\napply<MavenPublishPlugin>()"),
            "a plugin class in Groovy" to listOf("app/build.gradle.kts" to "apply plugin: 'application'\napply plugin: MavenPublishPlugin"),
            "the plugin manager" to listOf("app/build.gradle.kts" to "$app\npluginManager.apply(\"maven-publish\")"),
            "a catalog with another name" to listOf("app/build.gradle.kts" to "plugins { application\n alias(deps.plugins.pub)\n}"),
            "a name that is not in the catalog" to listOf("app/build.gradle.kts" to "plugins { application\n alias(libs.plugins.pub)\n}"),
            "an unknown plugin" to listOf("app/build.gradle.kts" to "plugins { application\n id(\"org.example.release\")\n}"),
            "a plugin after one that is not applied" to listOf("app/build.gradle.kts" to "plugins { application; id(\"a.b\") apply false; id(\"my.pub\") }"),
            "the old plugin" to listOf("app/build.gradle.kts" to "apply plugin: 'application'\napply plugin: 'maven'\nuploadArchives { }"),
        )
        for ((name, files) in layouts) {
            val all = linkedMapOf("settings.gradle.kts" to "include(\":app\")", "build.gradle.kts" to "", "app/build.gradle.kts" to app) + files
            val found = modules(*all.toList().toTypedArray())
            assertTrue(found.single { it.modulePath == "app" }.published != false, name)
            // What the root build configures for other modules says nothing about the root.
            assertEquals(null, found.singleOrNull { it.modulePath == "." }?.published, name)
        }
        val between = modules("settings.gradle.kts" to "include(\":g:app\")", "g/build.gradle.kts" to "subprojects { apply(plugin = \"maven-publish\") }", "g/app/build.gradle.kts" to app)
        assertEquals(true, between.single { it.modulePath == "g/app" }.published)

        val known = modules(
            "settings.gradle.kts" to "pluginManagement { plugins { id(\"my.other\") version \"1\" } }\nplugins { id(\"org.gradle.toolchains.foojay-resolver-convention\") version \"1\" }\ninclude(\":app\")\nproject(\":app\").projectDir = file(\"app\")",
            "build.gradle.kts" to "plugins { id(\"my.other\") apply false }\nallprojects { repositories { mavenCentral() } }\nsubprojects { apply(plugin = \"org.jetbrains.kotlin.jvm\") }",
            "gradle/libs.versions.toml" to "[plugins]\nboot = { id = \"org.springframework.boot\", version = \"3\" }\n",
            "app/build.gradle.kts" to "plugins {\n application\n kotlin(\"jvm\") version \"2\"\n alias(libs.plugins.boot)\n id(\"com.gradleup.shadow\") version \"8\"\n}\ndependencies { implementation(project(\":lib\")) }",
        )
        assertEquals(false, known.single { it.modulePath == "app" }.published)
    }

    @Test
    fun anArchiveIsNotPublishedOnlyWhenNoPomSaysOtherwise() {
        fun pom(name: String, body: String) = "<project><groupId>g</groupId><artifactId>$name</artifactId><version>1</version>$body</project>"
        fun plugin(name: String) = "<build><plugins><plugin><artifactId>$name</artifactId></plugin></plugins></build>"
        fun parent(name: String) = "<parent><groupId>g</groupId><artifactId>$name</artifactId><version>1</version></parent>"
        val skip = "<properties><maven.deploy.skip>true</maven.deploy.skip></properties>"
        val war = "<packaging>war</packaging>"
        fun of(body: String) = modules("pom.xml" to pom("a", body)).single().published
        assertEquals(null, of(skip + plugin("nexus-staging-maven-plugin")))
        assertEquals(null, of(skip + "<profiles><profile><id>release</id><properties><maven.deploy.skip>false</maven.deploy.skip></properties></profile></profiles>"))
        assertEquals(null, of(war + "<distributionManagement><repository><id>r</id></repository></distributionManagement>"))
        assertEquals(null, of(war + "<build><plugins><plugin><artifactId>maven-war-plugin</artifactId><configuration><attachClasses>true</attachClasses></configuration></plugin></plugins></build>"))
        assertEquals(null, of(war + parent("company-parent")))
        assertEquals(false, of(war + parent("spring-boot-starter-parent") + plugin("spring-boot-maven-plugin")))
        fun below(body: String) = modules("pom.xml" to pom("top", "<modules><module>web</module></modules>$body"), "web/pom.xml" to pom("web", war + parent("top"))).single { it.modulePath == "web" }.published
        assertEquals(false, below(""))
        assertEquals(null, below(plugin("central-publishing-maven-plugin")))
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
