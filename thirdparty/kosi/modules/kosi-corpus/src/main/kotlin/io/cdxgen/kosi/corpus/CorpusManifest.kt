package io.cdxgen.kosi.corpus

import java.nio.file.Files
import java.nio.file.Path

/**
 * The confidence ladder, loudest first: a finding is "at or above" a level
 * when its confidence sits at the same index or a lower one (an earlier
 * entry). Every reader ([CorpusEntry.minGatedConfidence], the
 * negative-control gate) validates against this one list, so a level added
 * to the schema has one place to land.
 */
val CONFIDENCE_LEVELS: List<String> = listOf("high", "medium", "low")

/**
 * Minimal parser for corpus.toml — the subset of TOML the corpus uses:
 * `[[fixtures]]` array tables plus `key = "string"` / `key = [...]` string
 * arrays. No TOML library (the dependency allowlist is closed). Entry order
 * is preserved so the bench runs fixtures deterministically.
 */
data class CorpusEntry(
    val slug: String,
    val tier: String,
    val path: String?,
    val repo: String?,
    val sha: String?,
    val capabilities: List<String>,
    val expectedFlows: String?,
    val features: List<String>,
    /**
     * Optional build-produced classpath file inside the entry's directory
     * (one jar path per line, `#` comments) — 02-ARCHITECTURE.md §3
     * acquisition order 2. Generated developer-side by
     * scripts/warm-corpus-classpath.sh; kosi never executes a build to make
     * one. When absent or unreadable, offline resolution runs and any gap is
     * diagnosed as classpath-partial.
     */
    val classpathFile: String?,
    /**
     * The FINDING FLOOR: the minimum slices this entry's resolved slot must
     * publish. The vuln tier carries one per repo — a change that takes a
     * deliberately vulnerable app to zero findings currently does so with a
     * green build, which is exactly how kosi arrived at reporting zero
     * findings on every real repo. Two-way, like every ratchet: below FAILS,
     * and materially above FAILS too until the floor is raised, so an
     * improvement is recorded rather than absorbed.
     */
    val minFindings: Int? = null,
    /**
     * The HIGH-confidence finding CEILING for a negative-control arm: an arm
     * whose sources are clean by construction and belong to upstream, so no
     * `kosi:want-not` annotation can be written into them. The jdk-foreign
     * arm (tier `jdk`, fetched by scripts/fetch-jdk-foreign.sh) pins 0: any
     * memory-safety finding at or above the gated confidence (see
     * [minGatedConfidence]) on the JDK foreign tests fails the row and names
     * the rule id and file as a false-positive candidate (the enforcement is
     * [NegativeControlGate], read by the bench runner). NULL = ungated, the
     * shape of every tier where findings are EXPECTED (vuln, repos) rather
     * than asserted absent.
     */
    val maxHighFindings: Int? = null,
    /**
     * The LOWEST confidence [maxHighFindings] counts, one of high, medium,
     * low, HIGH by default. The rule's own confidence decides: the FFM rules
     * report FFM-001 at medium and FFM-002 at low, so the default high kept
     * the jdk-foreign arm blind to a false positive from exactly the rules
     * the arm is the negative control FOR. The arm pins medium, which puts
     * FFM-001 and FFM-002 both inside the ceiling and leaves nothing below
     * it; an arm guarding against a HIGH-confidence rule alone stays on the
     * default. Wider means louder: a wider gate reports more candidates, so
     * the value belongs to the arm's declaration, not to a global switch.
     * The manifest rejects the key with a non-string value, and on an entry
     * that declares no [maxHighFindings] (it would widen nothing).
     */
    val minGatedConfidence: String = "high",
    /**
     * The findings [maxHighFindings] does not count because the arm's upstream
     * sources contain them on purpose (the JDK's negative tests call
     * `reinterpret` with an invalid size to assert that it throws). The gate
     * subtracts a finding that matches an entry before it applies the
     * ceiling, and fails when an entry matches nothing, so a listed finding
     * that stopped firing is removed rather than left to hide a later one.
     * Valid only next to [maxHighFindings], the ceiling it adjusts.
     */
    val knownFindings: List<KnownFinding> = emptyList(),
    /**
     * A per-entry override of `--deps-max-classes` for the deps slot.
     * AndroGoat's TRANSITIVE-warmed classpath (161 coordinates of AndroidX)
     * makes the default 500-class lowering fill any heap the corpus JVM can
     * spare; a per-entry cap keeps the slot measurable instead of letting
     * `ExitOnOutOfMemoryError` terminate a 70-minute run mid-tier. The
     * deps-class-limit diagnostic still names what was cut.
     */
    val depsMaxClasses: Int? = null,
    /**
     * The RESOLUTION-ERROR classes this entry's sources legitimately carry:
     * the frontend's `resolution-errors` diagnostic names the ERROR-
     * severity factories the analysis saw, and a class that is NOT here
     * fails the row — a fixture whose stub stopped typechecking (a missing
     * import, an unimplemented member) otherwise passed every want over
     * code the compiler rejects. The list is a RATCHET, not a licence:
     * adding a class is a reviewed change, and the count rides the
     * diagnostic for drift both ways. NULL = ungated (repo tiers: real code
     * under partial classpaths legitimately resolves imperfectly —
     * corpusFull measured ABSTRACT_MEMBER_NOT_IMPLEMENTED and a dozen
     * inference classes on the pinned repos, none of them a fixture
     * regression); an EMPTY list is a POSITIVE declaration that the entry
     * typechecks clean, and the two must not collapse into each other (the
     * first implementation parsed absent as empty and failed every repo row
     * — caught by the corpusFull, not by review).
     */
    val toleratedResolutionErrors: List<String>? = null,
) {
    fun validate() {
        if (path == null && repo == null) {
            throw IllegalArgumentException("corpus.toml entry $slug: either path or repo is required")
        }
        if (repo != null && sha == null) {
            throw IllegalArgumentException("corpus.toml entry $slug: repo entries must pin an exact sha")
        }
        if (slug.isBlank()) {
            throw IllegalArgumentException("corpus.toml entry: slug must not be blank")
        }
        if (maxHighFindings != null && maxHighFindings < 0) {
            throw IllegalArgumentException("corpus.toml entry $slug: max_high_findings must not be negative")
        }
        if (knownFindings.isNotEmpty() && maxHighFindings == null) {
            throw IllegalArgumentException(
                "corpus.toml entry $slug: known_findings has no effect without max_high_findings; " +
                    "declare the ceiling it adjusts",
            )
        }
        if (minGatedConfidence !in CONFIDENCE_LEVELS) {
            throw IllegalArgumentException(
                "corpus.toml entry $slug: min_gated_confidence must be one of " +
                    CONFIDENCE_LEVELS.joinToString(", ") + ", got '$minGatedConfidence'",
            )
        }
    }
}

/**
 * One finding a negative-control arm knowingly produces: the source is
 * deliberate misuse in upstream's own negative tests, and the rule is right to
 * report it. It matches a finding by [rule], [file] and [function] and not by
 * line, so an upstream edit that moves the statement does not break the
 * entry. [reason] is required and says why the finding is expected.
 */
data class KnownFinding(
    val rule: String,
    val file: String,
    val function: String,
    val reason: String,
)

data class CorpusManifest(
    val entries: List<CorpusEntry>,
) {
    /**
     * A tier no entry carries is a TYPO, not an empty selection. `corpusFull`
     * asked for `vuln` and `ported` — neither has ever existed in the
     * manifest — and quietly ran one of the five pinned repos while calling
     * itself the full run. Silently dropping an unknown tier turns a
     * misspelling into missing coverage that still exits zero. the BUNDLED
     * entries — the ones whose sources live in this repository under
     * `fixtures/`, so their reports are reproducible from a checkout alone
     * with no external clone. This is the golden gate's population, derived
     * rather than listed. It used to be the tier list `{"fixtures",
     * "async"}`, written two lines under a comment claiming "every bundled
     * fixture tier is golden-ratcheted ... A tier the goldens never see is a
     * tier whose drift they prove nothing about" — which was false for five
     * tiers and seventeen bundled fixtures the moment `frameworks` was added
     * (a later review). Every crypto fixture, every framework fixture (ktor,
     * spring, micronaut, quarkus, http4k, grpc) and the bundled vulnerable
     * service were outside the pin. A tier list has to be remembered; a
     * predicate over `path` cannot be forgotten, and a new bundled tier is
     * golden-ratcheted the day it is added. [excludedTiers] is the one place
     * an exception is stated out loud.
     */
    fun bundled(only: String? = null, excludedTiers: Set<String> = GOLDEN_EXCLUDED_TIERS): List<CorpusEntry> {
        val onlySlugs = only?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }?.toSet()
        return entries.filter { entry ->
            entry.path?.startsWith("fixtures/") == true &&
                entry.tier !in excludedTiers &&
                (onlySlugs == null || entry.slug in onlySlugs)
        }
    }

    fun select(tiers: Set<String>, only: String? = null): List<CorpusEntry> {
        val known = entries.map { it.tier }.toSet()
        val unknown = (tiers - known).sorted()
        require(unknown.isEmpty()) {
            "unknown corpus tier(s) ${unknown.joinToString(", ")}; corpus.toml has ${known.sorted().joinToString(", ")}"
        }
        // `only` is a comma-separated slug list — the corpusChanged
        // middle tier selects many repo rows in one invocation.
        val onlySlugs = only?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }?.toSet()
        return entries.filter { it.tier in tiers && (onlySlugs == null || it.slug in onlySlugs) }
    }

    companion object {
        /**
         * the bundled tiers the golden gate deliberately does NOT
         * pin, each for a reason that is stated rather than implied.
         *
         *  - `eap` targets a Kotlin EAP language version, so its report
         *    depends on the compiler the checkout happens to have; pinning
         *    a digest would ratchet the toolchain, not kosi.
         *
         * Anything else under `fixtures/` is pinned. Emptying this set is
         * always the safe direction; adding to it needs a sentence above.
         */
        val GOLDEN_EXCLUDED_TIERS = setOf("eap")

        fun parse(text: String): CorpusManifest {
            val tables = mutableListOf<LinkedHashMap<String, Any?>>()
            var current: LinkedHashMap<String, Any?>? = null
            var continuationDepth = 0
            val pending = StringBuilder()
            text.lines().forEachIndexed { index, rawLine ->
                if (continuationDepth > 0) {
                    // The body of a multi-line `known_findings` array: comments
                    // are stripped line by line, and the pieces join into the
                    // line the key started.
                    val piece = rawLine.substringBefore('#').trim()
                    pending.append(' ').append(piece)
                    continuationDepth += piece.count { it == '[' } - piece.count { it == ']' }
                    if (continuationDepth > 0) return@forEachIndexed
                }
                val lineNo = index + 1
                var line = rawLine.substringBefore('#').trim()
                if (continuationDepth == 0 && pending.isNotEmpty()) {
                    line = pending.toString().trim()
                    pending.setLength(0)
                } else if (line.startsWith("known_findings")) {
                    val depth = line.count { it == '[' } - line.count { it == ']' }
                    if (depth > 0) {
                        pending.append(line)
                        continuationDepth = depth
                        return@forEachIndexed
                    }
                }
                if (line.isEmpty()) return@forEachIndexed
                Regex("""^\[\[fixtures]]$""").matchEntire(line)?.let {
                    current = linkedMapOf()
                    tables.add(current!!)
                    return@forEachIndexed
                }
                Regex("""^\[\[[a-zA-Z]+]]$""").matchEntire(line)?.let {
                    throw IllegalArgumentException(
                        "corpus.toml:$lineNo: unknown array table $line (only [[fixtures]] is supported)",
                    )
                }
                Regex("""^\[[a-zA-Z]+]$""").matchEntire(line)?.let {
                    throw IllegalArgumentException("corpus.toml:$lineNo: unsupported table $line")
                }
                val kv = Regex("""^([a-zA-Z_]+)\s*=\s*(.+)$""").find(line)
                    ?: throw IllegalArgumentException("corpus.toml:$lineNo: cannot parse '$rawLine'")
                val (key, value) = kv.destructured
                val parsed: Any = if (key == "known_findings") {
                    parseKnownFindings(value, lineNo)
                } else if (value.startsWith("[")) {
                    Regex(""""([^"]*)"""").findAll(value).map { it.groupValues[1] }.toList()
                } else if (value.startsWith("\"")) {
                    value.removeSurrounding("\"")
                } else if (value.toIntOrNull() != null) {
                    // Integers: the vuln tier's min_findings floor.
                    value.toInt()
                } else {
                    throw IllegalArgumentException("corpus.toml:$lineNo: unsupported value for $key: $value")
                }
                val table = current
                    ?: throw IllegalArgumentException("corpus.toml:$lineNo: key outside a [[fixtures]] table")
                table[key] = parsed
            }
            val entries = tables.map { table -> entryFrom(table) }
            entries.forEach { it.validate() }
            return CorpusManifest(entries)
        }

        private val KNOWN_FINDING_KEYS = setOf("rule", "file", "function", "reason")

        /**
         * `known_findings = [{ rule = "...", file = "...", function = "...",
         * reason = "..." }, ...]`: an array of inline tables whose values are
         * all quoted strings. An unknown key, a value that is not a quoted
         * string, a missing key and an empty reason are manifest errors.
         */
        private fun parseKnownFindings(value: String, lineNo: Int): List<KnownFinding> {
            val text = value.trim()
            if (!text.startsWith("[") || !text.endsWith("]")) {
                throw IllegalArgumentException("corpus.toml:$lineNo: known_findings must be an array of inline tables")
            }
            var rest = text.removePrefix("[").removeSuffix("]").trim()
            val found = mutableListOf<KnownFinding>()
            while (rest.isNotEmpty()) {
                val open = rest.startsWith("{")
                val close = if (open) rest.indexOf('}') else -1
                if (!open || close < 0) {
                    throw IllegalArgumentException("corpus.toml:$lineNo: known_findings entries must be inline tables { rule = \"..\", ... }")
                }
                found.add(knownFindingFrom(rest.substring(1, close), lineNo))
                rest = rest.substring(close + 1).trim().removePrefix(",").trim()
            }
            return found
        }

        private fun knownFindingFrom(body: String, lineNo: Int): KnownFinding {
            val values = linkedMapOf<String, String>()
            var rest = body.trim()
            val pair = Regex("""^([a-z_]+)\s*=\s*"([^"]*)"\s*(,|$)""")
            while (rest.isNotEmpty()) {
                val m = pair.find(rest)
                    ?: throw IllegalArgumentException(
                        "corpus.toml:$lineNo: known_findings entry has a value that is not a quoted string near '$rest'",
                    )
                val key = m.groupValues[1]
                if (key !in KNOWN_FINDING_KEYS) {
                    throw IllegalArgumentException(
                        "corpus.toml:$lineNo: known_findings entry has unknown key '$key' " +
                            "(allowed: ${KNOWN_FINDING_KEYS.joinToString(", ")})",
                    )
                }
                if (values.put(key, m.groupValues[2]) != null) {
                    throw IllegalArgumentException("corpus.toml:$lineNo: known_findings entry repeats key '$key'")
                }
                rest = rest.substring(m.value.length).trim()
            }
            for (key in KNOWN_FINDING_KEYS) {
                if (values[key].isNullOrBlank()) {
                    throw IllegalArgumentException(
                        "corpus.toml:$lineNo: known_findings entry needs a non-empty $key" +
                            if (key == "reason") " (why the finding is expected)" else "",
                    )
                }
            }
            return KnownFinding(values.getValue("rule"), values.getValue("file"), values.getValue("function"), values.getValue("reason"))
        }

        fun load(file: Path): CorpusManifest = parse(Files.readString(file))

        private fun entryFrom(table: LinkedHashMap<String, Any?>): CorpusEntry {
            fun str(key: String): String? = table[key] as? String
            fun int(key: String): Int? = table[key] as? Int
            @Suppress("UNCHECKED_CAST")
            fun list(key: String): List<String> = (table[key] as? List<String>) ?: emptyList()
            val slugForErrors = str("slug") ?: "<no slug>"
            // `min_gated_confidence` is a quoted ladder step. An integer or
            // an array parses as a different type and `str()` would read it
            // as absent, which silently means the HIGH default; a key that
            // is present with the wrong type is a manifest error instead.
            if (table.containsKey("min_gated_confidence")) {
                if (table["min_gated_confidence"] !is String) {
                    throw IllegalArgumentException(
                        "corpus.toml entry $slugForErrors: min_gated_confidence must be a quoted string " +
                            "(one of ${CONFIDENCE_LEVELS.joinToString(", ")}), got ${table["min_gated_confidence"]}",
                    )
                }
                if (table["max_high_findings"] == null) {
                    throw IllegalArgumentException(
                        "corpus.toml entry $slugForErrors: min_gated_confidence has no effect without " +
                            "max_high_findings; declare the ceiling it widens",
                    )
                }
            }
            @Suppress("UNCHECKED_CAST")
            val knownFindings = (table["known_findings"] as? List<KnownFinding>) ?: emptyList()
            return CorpusEntry(
                slug = str("slug") ?: throw IllegalArgumentException("corpus.toml entry missing slug"),
                tier = str("tier") ?: throw IllegalArgumentException("corpus.toml entry ${str("slug")} missing tier"),
                path = str("path"),
                repo = str("repo"),
                sha = str("sha"),
                capabilities = list("capabilities"),
                expectedFlows = str("expected_flows"),
                features = list("features"),
                classpathFile = str("classpath_file"),
                minFindings = int("min_findings"),
                maxHighFindings = int("max_high_findings"),
                minGatedConfidence = str("min_gated_confidence") ?: "high",
                knownFindings = knownFindings,
                depsMaxClasses = int("deps_max_classes"),
                // NOT the `list()` helper: that coerces an absent key to
                // emptyList, collapsing "ungated" into "declared clean" —
                // the fix only holds if absence parses as null.
                toleratedResolutionErrors = table["tolerated_resolution_errors"] as? List<String>,
            )
        }
    }
}
