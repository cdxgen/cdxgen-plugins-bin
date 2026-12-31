package io.cdxgen.kosi.project

import io.cdxgen.kosi.schema.SafeFiles
import java.nio.file.Path

/**
 * Tells whether the build files say that a module is made for other projects
 * to use. True for a published module or a library, false for an application,
 * and null when nothing says either: the Kotlin plugin alone does not.
 */
internal class Publication(root: Path, rootBuildText: String) {

    /** What the root build file applies to every module below it. */
    private val shared = listOf("subprojects", "allprojects").mapNotNull { TextScan.block(rootBuildText, it) }.joinToString("\n")

    private val pluginByAlias: Map<String, String> = SafeFiles.readString(root.resolve("gradle/libs.versions.toml")).orEmpty()
        .substringAfter("[plugins]", "").substringBefore("\n[").lineSequence()
        .mapNotNull { CATALOG_ENTRY.find(it) }.associate { it.groupValues[1].replace('_', '-').replace('.', '-') to it.groupValues[2] }

    fun ofGradle(buildText: String): Boolean? {
        val text = withoutComments(buildText + "\n" + shared)
        val plugins = pluginsOf(text)
        return when {
            plugins.any { it in PUBLISHING || it in LIBRARIES } || PUBLISHING_BLOCK.containsMatchIn(text) -> true
            plugins.any { it in APPLICATIONS } -> false
            else -> null
        }
    }

    private fun pluginsOf(text: String): Set<String> {
        val applied = text.lineSequence().filterNot { NOT_APPLIED.containsMatchIn(it) }.joinToString("\n")
        val block = TextScan.allBlocks(applied, "plugins").joinToString("\n") { it.second }
        return (PLUGIN_ID.findAll(applied).map { it.groupValues[1] } + BARE_PLUGIN.findAll(block).map { it.groupValues[1] } +
            PLUGIN_ALIAS.findAll(applied).mapNotNull { pluginByAlias[it.groupValues[1].replace('.', '-').replace('_', '-')] }).toSet()
    }

    companion object {
        private val PUBLISHING = setOf("maven-publish", "ivy-publish", "com.vanniktech.maven.publish", "com.gradle.plugin-publish")
        private val LIBRARIES = setOf("java-library", "java-gradle-plugin", "com.android.library", "com.android.kotlin.multiplatform.library")
        private val APPLICATIONS = setOf("application", "war", "com.android.application")

        private val PUBLISHING_BLOCK = Regex("""(?m)^\s*(?:publishing|mavenPublishing)\s*\{""")
        private val NOT_APPLIED = Regex("""\bapply\s*\(?\s*false""")
        private val PLUGIN_ID = Regex("""(?:\bid\s*\(?|\bplugin\s*[:=])\s*["']([\w.-]+)["']""")
        private val PLUGIN_ALIAS = Regex("""\balias\s*\(\s*libs\.plugins\.([\w.]+?)\s*\)""")
        private val BARE_PLUGIN = Regex("""(?:^|[;\n])\s*`?([a-z][a-z-]*)`?\s*(?=$|[;\n])""")
        private val CATALOG_ENTRY = Regex("""^\s*([\w.-]+)\s*=\s*(?:\{.*?\bid\s*=\s*)?"([\w.-]+)""")

        fun withoutComments(text: String): String =
            text.replace(Regex("""/\*.*?\*/""", RegexOption.DOT_MATCHES_ALL), "").replace(Regex("""(?m)(?<![:"'\w])//.*$"""), "")

        fun ofMaven(pom: XmlElement): Boolean? {
            val skipsDeploy = pom.child("properties")?.textOr("maven.deploy.skip")?.trim() == "true" ||
                pom.child("build")?.child("plugins")?.childrenNamed("plugin").orEmpty()
                    .any { it.textOr("artifactId")?.trim() == "maven-deploy-plugin" && it.child("configuration")?.textOr("skip")?.trim() == "true" }
            return when {
                skipsDeploy || pom.textOr("packaging")?.trim() in setOf("war", "ear") -> false
                pom.child("distributionManagement")?.let { it.child("repository") ?: it.child("snapshotRepository") } != null -> true
                pom.textOr("packaging")?.trim() in setOf("maven-plugin", "bundle", "aar") -> true
                else -> null
            }
        }
    }
}
