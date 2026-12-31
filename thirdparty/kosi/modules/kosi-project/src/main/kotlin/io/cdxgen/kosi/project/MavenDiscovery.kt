package io.cdxgen.kosi.project

import io.cdxgen.kosi.schema.SafeFiles
import java.nio.file.Files
import java.nio.file.Path

/**
 * Minimal XML element over the text of a pom.xml — enough structure for
 * module discovery without pulling an XML library (the dependency allowlist
 * is closed). Handles nesting and text content; skips comments and
 * declarations. Self-closing tags and mismatched closers are tolerated.
 */
class XmlElement(
    val name: String,
    var text: String = "",
    val children: MutableList<XmlElement> = mutableListOf(),
    /** `name="value"` attributes on the opening tag (an Eclipse `.classpath` carries its jar rows as attributes). */
    val attrs: Map<String, String> = emptyMap(),
) {
    fun child(name: String): XmlElement? = children.firstOrNull { it.name == name }

    fun childrenNamed(name: String): List<XmlElement> = children.filter { it.name == name }

    fun textOr(name: String, fallback: String? = null): String? =
        child(name)?.text?.takeIf { it.isNotBlank() } ?: fallback

    fun attr(name: String): String? = attrs[name]

    /**
     * Depth-first search for the first element with [name] (e.g. Build/plugins).
     *
     * Iterative with an explicit stack (recursion audit): a document's
     * nesting depth is unbounded, and `XmlElement.parse` builds the tree
     * iteratively, so a pathologically nested pom parses fine and must not
     * overflow a recursive query over it. Same visit order as the recursive
     * form it replaces.
     */
    fun findRecursive(name: String): XmlElement? {
        val stack = ArrayDeque<XmlElement>()
        stack.addLast(this)
        while (stack.isNotEmpty()) {
            val element = stack.removeLast()
            element.childrenNamed(name).firstOrNull()?.let { return it }
            for (c in element.children.asReversed()) {
                stack.addLast(c)
            }
        }
        return null
    }

    companion object {
        private val TAG = Regex("""<(/?)([A-Za-z0-9_.:-]+)([^>]*?)(/?)>""")

        fun parse(text: String): XmlElement {
            val dotAll = setOf(RegexOption.DOT_MATCHES_ALL)
            val stripped = text
                .replace(Regex("""<!--.*?-->""", dotAll), "")
                .replace(Regex("""<\?.*?\?>""", dotAll), "")
                .replace(Regex("""<!\[CDATA\[(.*?)\]\]>""", dotAll)) { it.groupValues[1] }
            val fakeRoot = XmlElement("#document")
            val stack = ArrayDeque<XmlElement>()
            stack.addLast(fakeRoot)
            var lastMatchEnd = 0
            for (match in TAG.findAll(stripped)) {
                val (closing, tagName, _, selfClosing) = match.destructured
                val textContent = stripped.substring(lastMatchEnd, match.range.first).trim()
                if (textContent.isNotEmpty() && stack.size > 1) {
                    val owner = stack.last()
                    owner.text = if (owner.text.isEmpty()) textContent else owner.text
                }
                if (closing.isEmpty()) {
                    val element = XmlElement(tagName, "", attrs = parseAttrs(match.groupValues[3]))
                    stack.last().children.add(element)
                    if (selfClosing != "/") stack.addLast(element)
                } else {
                    val idx = stack.indexOfLast { it.name == tagName }
                    if (idx >= 0) {
                        while (stack.size > idx) stack.removeLast()
                    }
                }
                lastMatchEnd = match.range.last + 1
            }
            return fakeRoot.children.firstOrNull() ?: XmlElement("empty")
        }

        /** `name="value"` pairs from an opening tag's attribute text. */
        private val ATTR = Regex("""([A-Za-z0-9_.:-]+)\s*=\s*("[^"]*"|'[^']*')""")

        private fun parseAttrs(text: String): Map<String, String> {
            if (text.isBlank()) return emptyMap()
            val attrs = linkedMapOf<String, String>()
            for (match in ATTR.findAll(text)) {
                attrs[match.groupValues[1]] = match.groupValues[2].substring(1, match.groupValues[2].length - 1)
            }
            return attrs
        }
    }
}

/**
 * Parses Maven projects: the module list from <modules>, coordinates from
 * project/parent, and Kotlin compiler settings from plugin configuration.
 */
object MavenDiscovery {

    /** POMs can name each other as their parent. */
    private const val MAX_PARENTS = 20

    fun discover(root: Path): DiscoveryResult {
        val modules = mutableListOf<DiscoveredModule>()
        val poms = mutableListOf(root.resolve("pom.xml"))
        // Collect nested module poms breadth-first.
        var index = 0
        while (index < poms.size) {
            val pom = poms[index++]
            val text = SafeFiles.readString(pom) ?: continue
            val xml = XmlElement.parse(text)
            val modulesSection = xml.child("modules") ?: continue
            for (m in modulesSection.childrenNamed("module")) {
                // A <module> names a directory under the root. An absolute
                // path, `..`, or a linked directory that leads out of the
                // tree is not one of the project's modules.
                val dir = root.resolve(m.text.trim())
                if (!SafeFiles.isInside(root, dir)) continue
                // Normalized and de-duplicated, so a module list that names
                // a pom already queued (`<module>.</module>`, or two poms
                // naming each other) ends the walk instead of extending it.
                val nested = dir.resolve("pom.xml").normalize()
                if (SafeFiles.isRegularFile(nested) && nested !in poms) poms.add(nested)
            }
        }
        for (pom in poms) {
            val text = SafeFiles.readString(pom) ?: continue
            val xml = XmlElement.parse(text)
            val parent = xml.child("parent")
            val groupId = xml.textOr("groupId") ?: parent?.textOr("groupId")
            val artifactId = xml.textOr("artifactId") ?: continue
            val version = xml.textOr("version") ?: parent?.textOr("version")
            val dir = pom.parent ?: root
            val modulePath = if (dir == root) "." else root.relativize(dir).toString().replace('\\', '/')
            // sourceRoots are relative to the ANALYSIS root (that is what
            // SourceCollector resolves them against), so a nested module's
            // roots carry the module directory prefix.
            val roots = mutableListOf<String>()
            for (candidate in listOf("src/main/kotlin", "src/main/java")) {
                if (TextScan.isDirectory(dir, candidate)) {
                    roots.add(if (modulePath == ".") candidate else "$modulePath/$candidate")
                }
            }
            if (roots.isEmpty()) roots.add(modulePath)
            val props = xml.child("properties")
            modules.add(
                DiscoveredModule(
                    name = artifactId,
                    modulePath = modulePath,
                    platform = DiscoveredModule.PLATFORM_JVM,
                    workspaceMember = modulePath,
                    sourceRoots = roots,
                    declaredLanguageVersion = kotlinPluginSetting(text, "languageVersion"),
                    declaredApiVersion = kotlinPluginSetting(text, "apiVersion"),
                    jvmTarget = kotlinPluginSetting(text, "jvmTarget")
                        ?: props?.textOr("maven.compiler.target"),
                    purl = GradleDiscovery.purl(groupId, artifactId, version),
                    published = published(root, pom, xml),
                ),
            )
        }
        return DiscoveryResult(modules, buildSystem = "maven")
    }

    /** Reads the POMs above [pom] as far as they are in the workspace and asks [Publication]. */
    private fun published(root: Path, pom: Path, xml: XmlElement): Boolean? {
        val parents = mutableListOf<XmlElement>()
        var place = pom
        while (parents.size < MAX_PARENTS) {
            val parent = (parents.lastOrNull() ?: xml).child("parent") ?: return Publication.ofMaven(xml, parents, isWhole = true)
            val written = parent.child("relativePath")
            val target = place.resolveSibling(written?.text?.trim() ?: "../pom.xml").normalize()
            val file = if (written?.text?.isBlank() == true) null else target.takeIf { it.fileName.toString().endsWith(".xml") } ?: target.resolve("pom.xml")
            val above = file?.takeIf { SafeFiles.isInside(root, it) && SafeFiles.isRegularFile(it) }?.let { SafeFiles.readString(it) }?.let { XmlElement.parse(it) }
            if (above == null || above.textOr("artifactId")?.trim() != parent.textOr("artifactId")?.trim()) {
                return Publication.ofMaven(xml, parents, Publication.isKnownParent(parent.textOr("artifactId")?.trim()))
            }
            parents.add(above)
            place = file
        }
        return Publication.ofMaven(xml, parents, isWhole = false)
    }

    /**
     * Reads <languageVersion>/<apiVersion>/<jvmTarget> from the
     * kotlin-maven-plugin's <configuration> block. XML is parsed as XML (the
     * brace-block scanner in TextScan is for Gradle scripts and can never
     * match a pom), and a setting that is absent stays null — never guessed.
     */
    private fun kotlinPluginSetting(pomText: String, setting: String): String? {
        val pom = XmlElement.parse(pomText)
        val configuration = pom.findRecursive("plugins")
            ?.childrenNamed("plugin")
            ?.firstOrNull { plugin ->
                plugin.childrenNamed("artifactId").any { it.text.trim() == "kotlin-maven-plugin" }
            }
            ?.child("configuration")
            ?: return null
        val raw = configuration?.childrenNamed(setting)
            ?.firstOrNull { it.text.isNotBlank() }
            ?.text?.trim()
            ?: return null
        return TextScan.versionValue(raw) ?: raw.removeSurrounding("\"").ifBlank { null }
    }
}
