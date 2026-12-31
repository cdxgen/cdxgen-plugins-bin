package io.cdxgen.kosi.project

import io.cdxgen.kosi.schema.SafeFiles
import java.nio.file.Path

/**
 * Tells whether the build files say that a module is made for other projects
 * to use. True for a published module or a library. False for an application
 * when everything the build applies to it is known, and null otherwise: a
 * plugin of the project itself or a script it applies may publish the module.
 */
internal class Publication(private val root: Path, settingsText: String, buildTexts: Map<String, String>) {

    /** The build files without comments, by the path of their module such as `:app`. */
    private val builds = buildTexts.entries.associateTo(HashMap()) { (path, text) -> normalized(path) to withoutComments(text) }

    /** The build file of the module [path]. The settings need not name a module that only contains others. */
    private fun buildOf(path: String): String = builds.getOrPut(path) {
        listOf("build.gradle.kts", "build.gradle").firstNotNullOfOrNull { SafeFiles.readString(root.resolve(path.removePrefix(":").replace(':', '/')).resolve(it)) }.orEmpty().let(::withoutComments)
    }

    private val pluginByAlias: Map<String, String> = SafeFiles.readString(root.resolve("gradle/libs.versions.toml")).orEmpty()
        .substringAfter("[plugins]", "").substringBefore("\n[").lineSequence()
        .mapNotNull { CATALOG_ENTRY.find(it) }.associate { it.groupValues[1].replace('_', '-').replace('.', '-') to it.groupValues[2] }

    /** Settings can apply plugins and scripts to every module, too. The versions in `pluginManagement` apply nothing. */
    private val isSettingsKnown = withoutComments(settingsText).let { text ->
        val applied = TextScan.allBlocks(text, "pluginManagement").fold(text) { rest, block -> rest.replace(block.second, "") }
        isKnown(applied) && !CONFIGURES_MODULES.containsMatchIn(applied)
    }

    fun ofGradle(path: String): Boolean? {
        val module = normalized(path)
        val parents = generateSequence(module) { it.substringBeforeLast(':', "").takeIf { _ -> it != "" } }.drop(1).map(::buildOf).toList()
        val own = buildOf(module)
        val text = (listOf(forModules(own, listOf("subprojects")).first) + parents.flatMap { forModules(it, SHARED).second }).joinToString("\n")
        val plugins = pluginsOf(text)
        return when {
            // A build that also configures other modules may name the plugin for them alone.
            plugins.any { it in LIBRARIES || PUBLISHING.containsMatchIn(it) } || PUBLISHING_BLOCK.containsMatchIn(text) ->
                if (CONFIGURES_MODULES.containsMatchIn(forModules(own, SHARED).first)) null else true
            plugins.none { it in APPLICATIONS } -> null
            isSettingsKnown && isKnown(text) && parents.none { CONFIGURES_MODULES.containsMatchIn(forModules(it, SHARED).first) } -> false
            else -> null
        }
    }

    /** Splits [build] into its own part and the blocks called one of [names], which configure other modules. */
    private fun forModules(build: String, names: List<String>): Pair<String, List<String>> {
        val blocks = names.flatMap { name -> TextScan.allBlocks(build, name).filter { it.first == name }.map { name to it.second } }
        return blocks.fold(build) { rest, (name, body) -> rest.replace(Regex("""\b$name\s*\{${Regex.escape(body)}\}"""), "") } to blocks.map { it.second }
    }

    private fun pluginsOf(text: String): Set<String> {
        val applied = appliedIn(text)
        val block = TextScan.allBlocks(applied, "plugins").joinToString("\n") { it.second }
        return (PLUGIN_ID.findAll(applied).map { it.groupValues[1] } + BARE_PLUGIN.findAll(block).map { it.groupValues[1] } +
            PLUGIN_ALIAS.findAll(applied).mapNotNull { aliased(it) }).toSet()
    }

    private fun appliedIn(text: String): String = text.split('\n', ';').filterNot { NOT_APPLIED.containsMatchIn(it) }.joinToString("\n")

    private fun aliased(alias: MatchResult): String? = pluginByAlias[alias.groupValues[1].replace('.', '-').replace('_', '-')]

    /** True when [text] applies nothing but plugins that are known not to publish. */
    private fun isKnown(text: String): Boolean {
        val applied = appliedIn(text)
        val rest = applied.replace(PLUGIN_STATEMENT, "").replace(PLUGIN_ALIAS) { if (aliased(it) == null) it.value else "" }
        val left = TextScan.allBlocks(rest, "plugins").joinToString("\n") { it.second }.replace(PLUGIN_VERSION, "").replace(BARE_PLUGIN, "")
        return left.all { it.isWhitespace() || it == ';' } && !MAY_PUBLISH.containsMatchIn(rest) &&
            pluginsOf(text).all { it in APPLICATIONS || it in KNOWN || it.startsWith("org.jetbrains.kotlin") }
    }

    companion object {
        /** The plugins that publish a module, such as `maven-publish` and `com.vanniktech.maven.publish.base`. */
        private val PUBLISHING = Regex("""(?:maven|ivy|plugin)[.-]publish|^com\.jfrog\.artifactory$""")
        private val LIBRARIES = setOf("java-library", "java-gradle-plugin", "com.android.library", "com.android.kotlin.multiplatform.library")
        private val APPLICATIONS = setOf("application", "war", "com.android.application")
        private val SHARED = listOf("subprojects", "allprojects")

        /** Other plugins that do not publish a module. */
        private val KNOWN = setOf(
            "java", "java-base", "groovy", "scala", "antlr", "base", "distribution", "ear", "idea", "eclipse", "jacoco", "checkstyle", "pmd", "codenarc", "project-report",
            "jvm-test-suite", "test-report-aggregation", "jacoco-report-aggregation", "java-test-fixtures", "help-tasks", "version-catalog",
            "kotlin", "kotlin-android", "kotlin-kapt", "kotlin-parcelize", "kotlin-android-extensions", "kotlin-allopen", "kotlin-noarg", "kotlin-spring", "kotlin-jpa", "kotlin-serialization",
            "org.springframework.boot", "io.spring.dependency-management", "io.ktor.plugin", "io.micronaut.application", "io.micronaut.aot", "io.quarkus",
            "com.github.johnrengelman.shadow", "com.gradleup.shadow", "org.graalvm.buildtools.native", "com.google.cloud.tools.jib", "org.beryx.jlink", "org.beryx.runtime", "org.openjfx.javafxplugin",
            "org.jetbrains.compose", "org.jetbrains.compose.hot-reload", "com.google.devtools.ksp", "com.google.dagger.hilt.android", "dagger.hilt.android.plugin", "com.google.protobuf",
            "com.google.gms.google-services", "com.google.firebase.crashlytics", "com.google.firebase.firebase-perf", "androidx.navigation.safeargs", "androidx.navigation.safeargs.kotlin", "androidx.room",
            "androidx.baselineprofile", "app.cash.sqldelight", "com.apollographql.apollo", "com.apollographql.apollo3", "org.flywaydb.flyway", "org.liquibase.gradle", "nu.studer.jooq", "org.openapi.generator",
            "com.diffplug.spotless", "io.gitlab.arturbosch.detekt", "dev.detekt", "org.jlleitschuh.gradle.ktlint", "org.jmailen.kotlinter", "org.sonarqube", "org.owasp.dependencycheck", "org.cyclonedx.bom",
            "com.github.ben-manes.versions", "com.autonomousapps.dependency-analysis", "com.autonomousapps.build-health", "com.gorylenko.gradle-git-properties", "com.adarshr.test-logger",
            // These are for settings files.
            "org.gradle.toolchains.foojay-resolver", "org.gradle.toolchains.foojay-resolver-convention", "com.gradle.enterprise", "com.gradle.develocity", "com.android.settings",
        )

        private val PUBLISHING_BLOCK = Regex("""(?m)^\s*(?:publishing|mavenPublishing)\s*\{""")

        /** What applies a plugin or a script in a way that is not read, and the names a publication has in a build file. */
        private val MAY_PUBLISH = Regex("""\bapply\b|\bpluginManager\b|publish|publication|uploadArchives""", RegexOption.IGNORE_CASE)

        /** What configures another module, or every module of the build. */
        private val CONFIGURES_MODULES = Regex(
            """\b(?:subprojects|allprojects|childProjects|beforeProject|afterProject|projectsEvaluated|projectsLoaded|beforeEvaluate)\b|\bconfigure\s*\(|\bproject\s*\(\s*["']:[^)]*\)\s*(?:\{|\.(?!projectDir|name\b|buildFileName))""",
        )
        private val NOT_APPLIED = Regex("""\bapply\s*\(?\s*false""")
        private val PLUGIN_ID = Regex("""(?:\bid\s*\(?|\bplugin\s*[:=])\s*["']([\w.-]+)["']""")
        private val PLUGIN_ALIAS = Regex("""\balias\s*\(\s*libs\.plugins\.([\w.]+?)\s*\)""")
        private val PLUGIN_STATEMENT = Regex("""\bapply\s*\(?\s*plugin\s*[:=]\s*["'][\w.-]+["']\s*\)?|\bid\s*(?:\(\s*["'][\w.-]+["']\s*\)|["'][\w.-]+["'])|\bkotlin\s*\(\s*"[\w.-]+"\s*\)""")
        private val PLUGIN_VERSION = Regex("""\bversion\b[^;\n]*""")
        private val BARE_PLUGIN = Regex("""(?:^|[;\n])\s*`?([a-z][a-z-]*)`?\s*(?=$|[;\n])""")
        private val CATALOG_ENTRY = Regex("""^\s*([\w.-]+)\s*=\s*(?:\{.*?\bid\s*=\s*)?"([\w.-]+)""")

        private fun normalized(path: String): String = path.trim(':').let { if (it.isEmpty()) "" else ":$it" }

        fun withoutComments(text: String): String =
            text.replace(Regex("""/\*.*?\*/""", RegexOption.DOT_MATCHES_ALL), "").replace(Regex("""(?m)(?<![:"'\w])//.*$"""), "")

        /** Maven plugins that do not deploy an artifact, besides those of Maven itself. */
        private val KNOWN_MAVEN = setOf(
            "kotlin-maven-plugin", "spring-boot-maven-plugin", "quarkus-maven-plugin", "micronaut-maven-plugin", "exec-maven-plugin", "build-helper-maven-plugin", "jacoco-maven-plugin", "jib-maven-plugin",
            "native-maven-plugin", "frontend-maven-plugin", "flyway-maven-plugin", "liquibase-maven-plugin", "ktlint-maven-plugin", "detekt-maven-plugin", "spotless-maven-plugin", "versions-maven-plugin",
            "git-commit-id-maven-plugin", "dependency-check-maven", "cyclonedx-maven-plugin", "sonar-maven-plugin", "protobuf-maven-plugin", "openapi-generator-maven-plugin", "jetty-maven-plugin", "tomcat7-maven-plugin",
        )
        private val KNOWN_PARENTS = setOf("spring-boot-starter-parent", "micronaut-parent")

        /** [parents] are the POMs above [pom] in the workspace, and [isWhole] is false when another one is above them. */
        fun ofMaven(pom: XmlElement, parents: List<XmlElement>, isWhole: Boolean): Boolean? {
            val skipsDeploy = pom.child("properties")?.textOr("maven.deploy.skip")?.trim() == "true" ||
                pluginsOf(pom).any { it.textOr("artifactId")?.trim() == "maven-deploy-plugin" && it.child("configuration")?.textOr("skip")?.trim() == "true" }
            val packaging = pom.textOr("packaging")?.trim()
            val isArchive = packaging == "war" || packaging == "ear"
            val deploys = pom.child("distributionManagement")?.let { it.child("repository") ?: it.child("snapshotRepository") } != null
            return when {
                skipsDeploy || isArchive -> if (isWhole && (skipsDeploy || !deploys) && (listOf(pom) + parents).all { isKnown(it) }) false else null
                deploys || packaging in setOf("maven-plugin", "bundle", "aar") -> true
                else -> null
            }
        }

        fun isKnownParent(artifactId: String?): Boolean = artifactId in KNOWN_PARENTS

        private fun pluginsOf(pom: XmlElement): List<XmlElement> = pom.child("build").let { build ->
            listOf(build, build?.child("pluginManagement")).flatMap { it?.child("plugins")?.childrenNamed("plugin").orEmpty() }
        }

        /** True when nothing in [pom] deploys an artifact in another way, and no profile changes that. */
        private fun isKnown(pom: XmlElement): Boolean =
            pluginsOf(pom).all { plugin ->
                val name = plugin.textOr("artifactId")?.trim().orEmpty()
                (name in KNOWN_MAVEN || name.startsWith("maven-") && name.endsWith("-plugin")) && plugin.findRecursive("attachClasses") == null
            } && pom.child("profiles")?.childrenNamed("profile").orEmpty().all { profile ->
                listOf("build", "distributionManagement", "maven.deploy.skip").all { profile.findRecursive(it) == null }
            }
    }
}
