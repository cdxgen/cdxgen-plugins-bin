package io.cdxgen.kosi.corpus

import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.absolute
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Locates the kosi repository root from a module test's working directory
 * (Gradle runs tests with the module directory as the working directory, so
 * the root is two levels up). Every test that reads a repository file goes
 * through here and fails with a name when the layout moves.
 */
private fun kosiRepoRoot(): Path {
    var dir = Path.of("").toAbsolutePath()
    repeat(6) {
        if (Files.isRegularFile(dir.resolve("corpus.toml")) && Files.isDirectory(dir.resolve("scripts"))) return dir
        dir = dir.parent ?: return@repeat
    }
    error("could not locate the kosi repository root from ${Path.of("").toAbsolutePath()}")
}

/** Creates a temporary directory, runs [block], and removes the tree afterwards. */
private inline fun withTempDir(prefix: String, block: (Path) -> Unit) {
    val dir = Files.createTempDirectory(prefix)
    try {
        block(dir)
    } finally {
        dir.toFile().deleteRecursively()
    }
}

/**
 * The jdk-foreign arm's manifest contract: its own local-only tier, pinned
 * at the GA tag's commit, gated by `max_high_findings = 0`, and never
 * selected by the CI tier tasks.
 */
class JdkForeignArmManifestTest {

    private fun jdkForeignEntry(): CorpusEntry {
        val manifest = CorpusManifest.load(kosiRepoRoot().resolve("corpus.toml"))
        return manifest.entries.firstOrNull { it.slug == "jdk-foreign" }
            ?: error("corpus.toml carries no jdk-foreign entry")
    }

    @Test
    fun theArmPinsARepoAtAShaOnItsOwnTier() {
        val entry = jdkForeignEntry()
        assertEquals("jdk", entry.tier, "the arm must live on its own tier")
        assertEquals("https://github.com/openjdk/jdk", entry.repo)
        assertTrue(entry.sha?.matches(Regex("[0-9a-f]{40}")) == true, "the pin must be a full commit sha, got ${entry.sha}")
        assertEquals(null, entry.path, "the arm is a fetched repo, not a bundled fixture")
    }

    @Test
    fun theFieldsAreHonestForJdkSources() {
        val entry = jdkForeignEntry()
        // Repo-tier semantics: JDK sources under a partial classpath resolve
        // legitimately imperfectly, so the field is ABSENT (ungated), not an
        // empty list (which would declare "typechecks clean" and ratchet the
        // JDK's own typechecking).
        assertEquals(null, entry.toleratedResolutionErrors, "absent tolerated_resolution_errors = ungated, the honest repo-tier shape")
        assertTrue("memory-safety" in entry.capabilities, "the arm exists for the memory-safety negative control")
        assertTrue("ffm" in entry.capabilities, "the tree is the FFM rules' negative control")
        assertEquals(0, entry.maxHighFindings, "the arm's assertion is max_high_findings = 0")
        // The widening that makes the assertion mean something: the rules
        // the arm polices report below HIGH, so the gate must count medium.
        assertEquals("medium", entry.minGatedConfidence, "the arm gates FFM's medium, not the HIGH default")
    }

    /**
     * corpusQuick is the CI tier task and runs bundled tiers only; corpusFull
     * is the networked pinned-repo run. The jdk-foreign arm is LOCAL-ONLY
     * (the JVM arms split): neither task's --tier list may name `jdk`, or a
     * CI run would silently inherit a network fetch and a multi-gigabyte
     * tree. The lists are read from build.gradle.kts so the assertion moves
     * with the task definitions instead of a copy of them.
     */
    @Test
    fun noCiTierTaskPicksUpTheJdkTier() {
        val buildText = Files.readString(kosiRepoRoot().resolve("build.gradle.kts"))
        for (task in listOf("corpusQuick", "corpusFull")) {
            val match = Regex("""kosiTask\("$task",[\s\S]*?"--tier",\s*"([^"]+)"""").find(buildText)
                ?: error("build.gradle.kts no longer declares kosiTask(\"$task\") with a --tier list")
            val tiers = match.groupValues[1].split(',').map { it.trim() }
            assertTrue(
                "jdk" !in tiers,
                "the $task tier list is $tiers: the jdk-foreign arm must stay local-only",
            )
        }
    }

    @Test
    fun selectingTheJdkTierSelectsExactlyTheArm() {
        val manifest = CorpusManifest.load(kosiRepoRoot().resolve("corpus.toml"))
        val selected = manifest.select(setOf("jdk"))
        assertEquals(listOf("jdk-foreign"), selected.map { it.slug })
    }
}

/** `max_high_findings` parses, defaults to ungated, and rejects negatives. */
class MaxHighFindingsManifestTest {

    private fun parse(tierJdkEntry: String): CorpusEntry =
        CorpusManifest.parse(
            """
            [[fixtures]]
            slug = "jdk-foreign"
            tier = "jdk"
            repo = "https://github.com/openjdk/jdk"
            sha = "6c48f4ed707bf0b15f9b6098de30db8aae6fa40f"
            $tierJdkEntry
            """.trimIndent(),
        ).entries.single()

    @Test
    fun theCeilingParses() {
        assertEquals(0, parse("max_high_findings = 0").maxHighFindings)
        assertEquals(2, parse("max_high_findings = 2").maxHighFindings)
    }

    @Test
    fun absentStaysUngated() {
        assertEquals(null, parse("").maxHighFindings, "absent max_high_findings must parse as null, not 0")
    }

    @Test
    fun negativeCeilingFails() {
        val ex = assertFailsWith<IllegalArgumentException> { parse("max_high_findings = -1") }
        assertTrue(ex.message!!.contains("max_high_findings"))
    }
}

/**
 * `min_gated_confidence` parses next to `max_high_findings`, defaults to
 * HIGH, and rejects a level off the ladder: the widening that lets an arm
 * count findings its rules actually report must not accept a typo as a
 * level.
 */
class MinGatedConfidenceManifestTest {

    private fun parse(confidenceEntry: String): CorpusEntry =
        CorpusManifest.parse(
            """
            [[fixtures]]
            slug = "jdk-foreign"
            tier = "jdk"
            repo = "https://github.com/openjdk/jdk"
            sha = "6c48f4ed707bf0b15f9b6098de30db8aae6fa40f"
            max_high_findings = 0
            $confidenceEntry
            """.trimIndent(),
        ).entries.single()

    @Test
    fun theLadderLevelsParse() {
        assertEquals("high", parse("").minGatedConfidence, "absent parses as the HIGH default")
        assertEquals("medium", parse("min_gated_confidence = \"medium\"").minGatedConfidence)
        assertEquals("low", parse("min_gated_confidence = \"low\"").minGatedConfidence)
    }

    @Test
    fun aLevelOffTheLadderFails() {
        val ex = assertFailsWith<IllegalArgumentException> { parse("min_gated_confidence = \"critical\"") }
        assertTrue(ex.message!!.contains("min_gated_confidence"), ex.message)
    }

    @Test
    fun aNonStringValueFailsInsteadOfMeaningHigh() {
        for (value in listOf("1", "[\"medium\"]")) {
            val ex = assertFailsWith<IllegalArgumentException> { parse("min_gated_confidence = $value") }
            assertTrue(ex.message!!.contains("quoted string"), "value $value: ${ex.message}")
        }
    }

    @Test
    fun theWideningNeedsTheCeilingItWidens() {
        val ex = assertFailsWith<IllegalArgumentException> {
            CorpusManifest.parse(
                """
                [[fixtures]]
                slug = "no-ceiling"
                tier = "fixtures"
                path = "fixtures/x"
                min_gated_confidence = "medium"
                """.trimIndent(),
            )
        }
        assertTrue(ex.message!!.contains("max_high_findings"), ex.message)
    }
}

/**
 * The negative-control gate's logic. The finding fixture carries the fields
 * the rendered violation names, so every test asserts on what a gate
 * failure would actually print.
 */
class KnownFindingsManifestTest {

    private fun parse(extra: String, ceiling: Boolean = true): CorpusEntry =
        CorpusManifest.parse(
            """
            [[fixtures]]
            slug = "jdk-foreign"
            tier = "jdk"
            repo = "https://github.com/openjdk/jdk"
            sha = "6c48f4ed707bf0b15f9b6098de30db8aae6fa40f"
            ${if (ceiling) "max_high_findings = 0" else ""}
            $extra
            """.trimIndent(),
        ).entries.single()

    private val one = """known_findings = [{ rule = "R1", file = "a/A.java", function = "A.f", reason = "negative test" }]"""

    @Test
    fun anEntryParsesOnOneLineOrAcrossLines() {
        assertEquals(KnownFinding("R1", "a/A.java", "A.f", "negative test"), parse(one).knownFindings.single())
        val multi = parse(
            "known_findings = [\n  { rule = \"R1\", file = \"a\", function = \"f\", reason = \"x\" }, # first\n" +
                "  { rule = \"R2\", file = \"b\", function = \"g\", reason = \"y\" },\n]",
        )
        assertEquals(listOf("R1", "R2"), multi.knownFindings.map { it.rule })
        assertEquals(emptyList(), parse("").knownFindings)
    }

    private fun rejects(extra: String, fragment: String, ceiling: Boolean = true) {
        val error = assertFailsWith<IllegalArgumentException> { parse(extra, ceiling) }
        assertTrue(fragment in (error.message ?: ""), "expected '$fragment' in: ${error.message}")
    }

    @Test
    fun parsingIsStrict() {
        rejects("""known_findings = [{ rule = "R1", file = "a", function = "f", reason = "x", line = "3" }]""", "unknown key 'line'")
        rejects("""known_findings = [{ rule = "R1", file = "a", function = "f" }]""", "non-empty reason")
        rejects("""known_findings = [{ rule = "R1", file = "a", function = "f", reason = "  " }]""", "non-empty reason")
        rejects("""known_findings = [{ rule = "R1", file = "a", reason = "x" }]""", "non-empty function")
        rejects("""known_findings = [{ rule = "R1", file = "a", function = "f", reason = 3 }]""", "not a quoted string")
        rejects("""known_findings = ["R1"]""", "inline tables")
        rejects(one, "without max_high_findings", ceiling = false)
    }
}

class NegativeControlGateTest {

    private fun finding(
        ruleId: String,
        confidence: String,
        file: String,
        line: Int,
        function: String = "test.jdk.X.method",
    ) = io.cdxgen.kosi.schema.MemorySafetyFinding(
        ruleId = ruleId,
        cwe = 416,
        kind = "native-memory-lifecycle",
        severity = "medium",
        confidence = confidence,
        message = "message",
        file = file,
        line = line,
        column = 1,
        function = function,
        purl = null,
        flow = emptyList(),
        fingerprint = "fingerprint",
    )

    @Test
    fun aHighConfidenceFindingIsAViolationNamingRuleIdAndFile() {
        val violations = NegativeControlGate.violations(
            listOf(finding("KOSI-MS-UNSAFE-002", "high", "test/jdk/java/foreign/X.java", 42)),
            0,
        )
        assertEquals(1, violations.size)
        val line = violations.single()
        assertTrue("KOSI-MS-UNSAFE-002" in line, "the violation must name the rule id: $line")
        assertTrue("test/jdk/java/foreign/X.java:42" in line, "the violation must name the file and line: $line")
        assertTrue("false-positive candidate" in line, "the violation must read as a false-positive candidate: $line")
    }

    @Test
    fun mediumAndLowConfidenceFindingsAreNotViolations() {
        val violations = NegativeControlGate.violations(
            listOf(
                finding("KOSI-MS-FFM-001", "medium", "a.java", 1),
                finding("KOSI-MS-FFM-002", "low", "b.java", 2),
            ),
            0,
        )
        assertEquals(emptyList(), violations, "the default gate counts HIGH confidence only")
    }

    @Test
    fun theGatedConfidenceIsAnArgumentAndMediumPullsTheFfmRulesIn() {
        val findings = listOf(
            finding("KOSI-MS-FFM-001", "medium", "a.java", 1),
            finding("KOSI-MS-FFM-002", "low", "b.java", 2),
        )
        // The jdk-foreign arm's widening: medium puts FFM-001 inside the
        // ceiling and leaves FFM-002 below it.
        val medium = NegativeControlGate.violations(findings, 0, "medium")
        assertEquals(1, medium.size, "$medium")
        assertTrue("KOSI-MS-FFM-001" in medium.single() && "MEDIUM-confidence" in medium.single(), medium.single())
        // The widest gate counts the ladder's floor too.
        val low = NegativeControlGate.violations(findings, 0, "low")
        assertEquals(2, low.size, "$low")
        assertTrue("LOW-confidence" in low[1], low[1])
        // A level off the ladder is a usage error, not a silent default.
        assertFailsWith<IllegalArgumentException> {
            NegativeControlGate.violations(findings, 0, "critical")
        }
    }

    @Test
    fun theCeilingIsHonoredAndSortedStably() {
        val findings = listOf(
            finding("R2", "high", "b.java", 7),
            finding("R1", "high", "a.java", 3),
        )
        assertEquals(emptyList(), NegativeControlGate.violations(findings, 2), "under the ceiling the arm passes")
        val over = NegativeControlGate.violations(findings, 1)
        // Past the ceiling every HIGH finding is named, in the finding
        // comparator's order (file before rule id), so the lines are
        // deterministic across runs and none of the candidates is hidden.
        assertEquals(2, over.size, "$over")
        assertTrue("a.java:3" in over[0] && "b.java:7" in over[1], "the violation lines must be deterministic: $over")
    }

    private val knownEntry = KnownFinding("R1", "a.java", "test.jdk.X.method", "deliberate misuse")

    @Test
    fun aKnownFindingIsSubtractedBeforeTheCeilingAndNotByLine() {
        val findings = listOf(finding("R1", "medium", "a.java", 3), finding("R2", "medium", "b.java", 9))
        assertEquals(1, NegativeControlGate.knownMatched(findings, "medium", listOf(knownEntry)))
        // The R1 finding is known (whatever its line), the R2 one still counts.
        val over = NegativeControlGate.violations(findings, 0, "medium", listOf(knownEntry))
        assertEquals(1, over.size, "$over")
        assertTrue("R2" in over[0], "$over")
        val moved = listOf(finding("R1", "medium", "a.java", 400))
        assertEquals(emptyList(), NegativeControlGate.violations(moved, 0, "medium", listOf(knownEntry)))
        // A different function or file is not the known finding.
        val other = listOf(finding("R1", "medium", "a.java", 3, function = "test.jdk.X.other"))
        assertEquals(1, NegativeControlGate.violations(other, 0, "medium", listOf(knownEntry)).count { "R1" in it && "a.java:3" in it })
    }

    @Test
    fun aKnownEntryThatNoLongerFiresFailsTheGateAndNamesItself() {
        val stale = NegativeControlGate.violations(emptyList(), 0, "medium", listOf(knownEntry))
        assertEquals(1, stale.size, "$stale")
        assertTrue("stale" in stale[0] && "R1" in stale[0] && "a.java" in stale[0] && "test.jdk.X.method" in stale[0], "$stale")
        // Below the gated confidence the finding does not fire either.
        val low = listOf(finding("R1", "low", "a.java", 3))
        assertEquals(1, NegativeControlGate.violations(low, 0, "medium", listOf(knownEntry)).size)
    }

    @Test
    fun noFindingsMeansNoViolations() {
        assertEquals(emptyList(), NegativeControlGate.violations(emptyList(), 0))
    }

    @Test
    fun aRunThatLoweredNothingMeasuredNothing() {
        assertTrue(
            NegativeControlGate.vacuityReason(0, 0, 0, 20, 0) != null,
            "zero lowered functions means a vacuous ceiling",
        )
        assertTrue(
            NegativeControlGate.vacuityReason(5, 0, 0, 0, 0) != null,
            "an empty parse measured nothing either",
        )
        assertFalse(
            NegativeControlGate.vacuityReason(7, 0, 0, 10, 0) != null,
            "a Kotlin tree that lowered most of its callables measured something",
        )
    }

    @Test
    fun eachLanguageMustLowerMostOfItsOwnCallables() {
        // Java bodies lower now, so an unlowered Java half is a real gap the
        // reason names, not the structural absence the old share floor
        // covered for.
        val reason = NegativeControlGate.vacuityReason(5, 0, 0, 10, 40)
        assertTrue(reason != null && "Java lowered 0 of 40" in reason, "$reason")
        assertFalse(NegativeControlGate.vacuityReason(47, 40, 40, 10, 40) != null, "both halves covered")
        // Most is strictly more than half: 20 of 40 misses, 21 of 40 passes.
        assertTrue(NegativeControlGate.vacuityReason(21, 21, 20, 0, 40) != null, "half the Java tree is not most")
        assertFalse(NegativeControlGate.vacuityReason(21, 21, 21, 0, 40) != null, "a majority passes")
    }

    @Test
    fun loweredKotlinFunctionsNeverRedeemUnloweredJavaCallables() {
        val reason = NegativeControlGate.vacuityReason(5000, 134, 1, 100, 134)
        assertTrue(
            reason != null && "Java lowered 1 of 134" in reason && "Kotlin lowered" !in reason!!,
            "lowered Kotlin must not redeem a Java tree, and the reason must name only the short leg: $reason",
        )
    }

    @Test
    fun javaBodiesAttemptedButNotLoweredInFullDoNotCount() {
        // 134 Java bodies attempted, 10 of them lowered with no failure: the
        // attempt count would pass this tree, the clean count does not.
        val reason = NegativeControlGate.vacuityReason(134, 134, 10, 0, 134)
        assertTrue(reason != null && "Java lowered 10 of 134" in reason, "$reason")
    }

    @Test
    fun theKotlinFigureExcludesEveryJavaBodyAttempted() {
        // 20 functions in all, 15 of them Java attempts: the Kotlin half
        // attempted 5 of its 10 parsed callables, however clean the Java was.
        val reason = NegativeControlGate.vacuityReason(20, 15, 15, 10, 15)
        assertTrue(reason != null && "Kotlin lowered 5 of 10" in reason, "$reason")
    }

    @Test
    fun negativeCeilingIsRejected() {
        assertFailsWith<IllegalArgumentException> {
            NegativeControlGate.violations(emptyList(), -1)
        }
    }
}

/**
 * The fetch script's no-network contract, driven through a LOCAL fixture
 * repository over file:// (the same transports `git ls-remote` and
 * `git clone` take for a remote, minus the network): argument handling, the
 * clean refusals, and the sparse layout a successful fetch leaves.
 */
class JdkForeignFetchScriptTest {

    private val repoRoot = kosiRepoRoot()
    private val script = repoRoot.resolve("scripts/fetch-jdk-foreign.sh").absolute().toString()

    /**
     * One commit tagged `jdk-test-ga` (annotated, like a GA tag), holding a
     * foreign test file and an unrelated source file. Returns the commit sha
     * (what a GA tag peels to) and the repository's file:// URL. With
     * [secondCommit], a second commit tagged `jdk-test-next-ga` is added so
     * the off-sha refusal has a real tag to advance to.
     */
    private fun fixtureRepo(tempDir: Path, secondCommit: Boolean = false): Pair<String, String> {
        val repo = tempDir.resolve("fixture-repo")
        Files.createDirectories(repo.resolve("test/jdk/java/foreign"))
        Files.createDirectories(repo.resolve("src/other"))
        Files.writeString(repo.resolve("test/jdk/java/foreign/Ffm.java"), "class Ffm {}\n")
        Files.writeString(repo.resolve("src/other/Other.java"), "class Other {}\n")
        git(repo, "init", "--initial-branch=main")
        git(repo, "config", "user.name", "Corpus Fixture")
        git(repo, "config", "user.email", "corpus-fixture@example.invalid")
        git(repo, "config", "commit.gpgsign", "false")
        git(repo, "config", "uploadpack.allowFilter", "true")
        git(repo, "config", "uploadpack.allowAnySHA1InWant", "true")
        git(repo, "add", "-A")
        git(repo, "commit", "-m", "foreign tests")
        git(repo, "tag", "-a", "jdk-test-ga", "-m", "ga")
        val first = git(repo, "rev-parse", "HEAD").trim()
        if (secondCommit) {
            Files.writeString(repo.resolve("test/jdk/java/foreign/More.java"), "class More {}\n")
            git(repo, "add", "-A")
            git(repo, "commit", "-m", "more foreign tests")
            git(repo, "tag", "-a", "jdk-test-next-ga", "-m", "next ga")
        }
        return first to repo.absolute().toUri().toString()
    }

    private fun git(dir: Path, vararg args: String): String {
        val process = ProcessBuilder("git", "-C", dir.toString(), *args)
            .redirectErrorStream(true)
            .start()
        val out = process.inputStream.bufferedReader().readText()
        process.waitFor()
        if (process.exitValue() != 0) {
            error("git ${args.joinToString(" ")} failed in $dir:\n$out")
        }
        return out
    }

    /** The manifest the script checks the resolved pin against. */
    private fun manifestFor(tempDir: Path, sha: String): Path {
        val manifest = tempDir.resolve("corpus.toml")
        Files.writeString(
            manifest,
            """
            [[fixtures]]
            slug = "jdk-foreign"
            tier = "jdk"
            repo = "https://example.invalid/openjdk/jdk"
            sha = "$sha"
            max_high_findings = 0
            """.trimIndent() + "\n",
        )
        return manifest
    }

    private fun run(vararg args: String): Triple<Int, String, String> {
        val process = ProcessBuilder("bash", script, *args)
            .redirectErrorStream(false)
            .start()
        val stdout = process.inputStream.bufferedReader().readText()
        val stderr = process.errorStream.bufferedReader().readText()
        process.waitFor()
        return Triple(process.exitValue(), stdout, stderr)
    }

    @Test
    fun helpExitsZeroAndNamesTheContract() {
        val (code, stdout, _) = run("--help")
        assertEquals(0, code)
        assertTrue("test/jdk/java/foreign" in stdout, "usage must name the sparse directory")
        assertTrue("--tag" in stdout, "usage must name the pin flag")
    }

    @Test
    fun unknownFlagIsAUsageError() {
        val (code, _, stderr) = run("--frob")
        assertEquals(2, code)
        assertTrue("unknown argument '--frob'" in stderr, stderr)
    }

    @Test
    fun missingTagValueIsAUsageError() {
        val (code, _, stderr) = run("--tag")
        assertEquals(2, code)
        assertTrue("--tag needs a value" in stderr, stderr)
    }

    @Test
    fun aPinThatResolvesToNothingIsRefusedBeforeAnythingIsFetched() = withTempDir("jdk-fetch-badpin") { tempDir ->
        val (_, url) = fixtureRepo(tempDir)
        val cacheRoot = tempDir.resolve("cache")
        val (code, _, stderr) = run(
            "--repo", url, "--tag", "jdk-does-not-exist-ga",
            "--cache-root", cacheRoot.toString(),
            "--manifest", manifestFor(tempDir, "0".repeat(40)).toString(),
        )
        assertEquals(2, code, "an unresolvable pin must be a clean refusal")
        assertTrue("jdk-does-not-exist-ga" in stderr, stderr)
        assertTrue("refusing" in stderr, stderr)
        assertTrue(!Files.exists(cacheRoot), "a refused fetch must not create the cache")
    }

    @Test
    fun aRemoteThatCannotBeReachedIsRefusedCleanly() = withTempDir("jdk-fetch-unreachable") { cacheRoot ->
        val (code, _, stderr) = run(
            "--repo", cacheRoot.resolve("no-such-repo").toString(),
            "--cache-root", cacheRoot.toString(),
            "--manifest", cacheRoot.resolve("corpus.toml").toString(),
        )
        assertEquals(2, code)
        assertTrue("cannot reach" in stderr, stderr)
    }

    @Test
    fun theFetchLandsOnlyTheForeignTreeAtThePinnedCommit() = withTempDir("jdk-fetch-happy") { tempDir ->
        val (sha, url) = fixtureRepo(tempDir)
        val cacheRoot = tempDir.resolve("cache")
        val (code, stdout, stderr) = run(
            "--repo", url, "--tag", "jdk-test-ga",
            "--cache-root", cacheRoot.toString(),
            "--manifest", manifestFor(tempDir, sha).toString(),
        )
        assertEquals(0, code, stderr)
        val cache = cacheRoot.resolve("jdk-foreign")
        assertTrue(Files.isDirectory(cache.resolve("test/jdk/java/foreign")), "the sparse directory must be present")
        assertTrue(!Files.exists(cache.resolve("src")), "nothing outside the cone may be materialised")
        assertEquals(sha, git(cache, "rev-parse", "HEAD").trim(), "HEAD must sit at the pinned commit (the bench's sha check)")
        assertTrue(sha in stdout, "the resolved commit must be reported: $stdout")
    }

    @Test
    fun aSecondRunOfTheSamePinIsIdempotent() = withTempDir("jdk-fetch-twice") { tempDir ->
        val (sha, url) = fixtureRepo(tempDir)
        val cacheRoot = tempDir.resolve("cache")
        val manifest = manifestFor(tempDir, sha).toString()
        val first = run("--repo", url, "--tag", "jdk-test-ga", "--cache-root", cacheRoot.toString(), "--manifest", manifest)
        assertEquals(0, first.first)
        val (code, stdout, stderr) = run("--repo", url, "--tag", "jdk-test-ga", "--cache-root", cacheRoot.toString(), "--manifest", manifest)
        assertEquals(0, code, stderr)
        assertTrue("already at" in stdout, stdout)
    }

    @Test
    fun aCacheWhoseSparseDirectoryWasDeletedIsFetchedAgain() = withTempDir("jdk-fetch-repair") { tempDir ->
        val (sha, url) = fixtureRepo(tempDir)
        val cacheRoot = tempDir.resolve("cache")
        val manifest = manifestFor(tempDir, sha).toString()
        assertEquals(0, run("--repo", url, "--tag", "jdk-test-ga", "--cache-root", cacheRoot.toString(), "--manifest", manifest).first)
        val cache = cacheRoot.resolve("jdk-foreign")
        cache.resolve("test/jdk/java/foreign").toFile().deleteRecursively()
        val (code, stdout, stderr) = run("--repo", url, "--tag", "jdk-test-ga", "--cache-root", cacheRoot.toString(), "--manifest", manifest)
        assertEquals(0, code, stderr)
        assertTrue("already at" !in stdout, "a cache without the sparse directory is not already fetched: $stdout")
        assertTrue(Files.isDirectory(cache.resolve("test/jdk/java/foreign")), "the sparse directory must be restored")
    }

    @Test
    fun aManifestWithoutSpacesAroundTheEqualsSignStillYieldsThePin() = withTempDir("jdk-fetch-compact") { tempDir ->
        val (sha, url) = fixtureRepo(tempDir)
        val manifest = tempDir.resolve("corpus.toml")
        Files.writeString(manifest, "[[fixtures]]\nslug=\"jdk-foreign\"\ntier=\"jdk\"\nsha=\"$sha\"\n")
        val (code, _, stderr) = run(
            "--repo", url, "--tag", "jdk-test-ga",
            "--cache-root", tempDir.resolve("cache").toString(),
            "--manifest", manifest.toString(),
        )
        assertEquals(0, code, stderr)
    }

    @Test
    fun aManifestPinThatDisagreesWithTheTagIsRefused() = withTempDir("jdk-fetch-mismatch") { tempDir ->
        val (_, url) = fixtureRepo(tempDir)
        val cacheRoot = tempDir.resolve("cache")
        val (code, _, stderr) = run(
            "--repo", url, "--tag", "jdk-test-ga",
            "--cache-root", cacheRoot.toString(),
            "--manifest", manifestFor(tempDir, "f".repeat(40)).toString(),
        )
        assertEquals(2, code, "a manifest and a tag that disagree must be a refusal")
        assertTrue("pins" in stderr && "corpus.toml" in stderr, stderr)
        assertTrue(!Files.exists(cacheRoot), "a refused fetch must not create the cache")
    }

    @Test
    fun forceReplacesAnOffShaCache() = withTempDir("jdk-fetch-force") { tempDir ->
        val (firstSha, url) = fixtureRepo(tempDir, secondCommit = true)
        val cacheRoot = tempDir.resolve("cache")
        val firstManifest = manifestFor(tempDir, firstSha).toString()
        run("--repo", url, "--tag", "jdk-test-ga", "--cache-root", cacheRoot.toString(), "--manifest", firstManifest)
        // Advancing the pin: a different tag, a manifest updated to match,
        // and a cache now sitting at the OLD commit. Without --force this is
        // a refusal; with it the cache is replaced.
        val nextSha = git(tempDir.resolve("fixture-repo"), "rev-parse", "HEAD").trim()
        val nextManifest = manifestFor(tempDir, nextSha).toString()
        val refused = run("--repo", url, "--tag", "jdk-test-next-ga", "--cache-root", cacheRoot.toString(), "--manifest", nextManifest)
        assertEquals(2, refused.first)
        assertTrue("--force" in refused.third, refused.third)
        val forced = run("--repo", url, "--tag", "jdk-test-next-ga", "--force", "--cache-root", cacheRoot.toString(), "--manifest", nextManifest)
        assertEquals(0, forced.first, forced.third)
        assertEquals(nextSha, git(cacheRoot.resolve("jdk-foreign"), "rev-parse", "HEAD").trim())
    }
}

/**
 * The assertion path's no-network contract: the runner refuses a missing
 * cache (naming the fetch script) and usage errors, without ever reaching
 * gradle. The gate's verdict itself is covered by the gate tests and the
 * bench module's arm test.
 */
class JdkForeignAssertScriptTest {

    private val repoRoot = kosiRepoRoot()
    private val script = repoRoot.resolve("scripts/jdk-foreign-assert.sh").absolute().toString()

    private fun run(vararg args: String): Triple<Int, String, String> = runScript(script, *args)

    private fun runScript(scriptPath: String, vararg args: String): Triple<Int, String, String> {
        val process = ProcessBuilder("bash", scriptPath, *args)
            .redirectErrorStream(false)
            .start()
        val stdout = process.inputStream.bufferedReader().readText()
        val stderr = process.errorStream.bufferedReader().readText()
        process.waitFor()
        return Triple(process.exitValue(), stdout, stderr)
    }

    /**
     * A copy of the script inside a temporary repository root. The script
     * reads the arm from `<repo root>/.corpus-cache`, so a copy under a
     * scratch root is how a test controls the cache without touching the
     * real one.
     */
    private fun scriptIn(scratchRoot: Path): String {
        val scripts = scratchRoot.resolve("scripts")
        Files.createDirectories(scripts)
        val copy = scripts.resolve("jdk-foreign-assert.sh")
        Files.copy(repoRoot.resolve("scripts/jdk-foreign-assert.sh"), copy)
        return copy.absolute().toString()
    }

    @Test
    fun helpExitsZero() {
        val (code, stdout, _) = run("--help")
        assertEquals(0, code)
        assertTrue("jdk-foreign" in stdout)
    }

    @Test
    fun unknownFlagIsAUsageError() {
        val (code, _, stderr) = run("--frob")
        assertEquals(2, code)
        assertTrue("unknown argument '--frob'" in stderr, stderr)
    }

    @Test
    fun aMissingCacheIsRefusedWithoutReachingGradle() = withTempDir("jdk-assert-absent") { scratch ->
        val (code, _, stderr) = runScript(scriptIn(scratch), "--no-fetch")
        assertEquals(2, code, "a missing cache must be a refusal, not a gradle run")
        assertTrue("fetch-jdk-foreign.sh" in stderr, stderr)
        assertTrue("refusing" in stderr, stderr)
    }

    @Test
    fun theSparseTreeIsWhatTheRunnerRequires() = withTempDir("jdk-assert-hollow") { scratch ->
        // A cache directory that exists but carries no foreign tree is the
        // shape a half-finished fetch leaves; the runner must not analyse it.
        Files.createDirectories(scratch.resolve(".corpus-cache/jdk-foreign"))
        val (code, _, stderr) = runScript(scriptIn(scratch), "--no-fetch")
        assertEquals(2, code)
        assertTrue("test/jdk/java/foreign" in stderr, stderr)
    }

    @Test
    fun theCacheRootFlagIsGoneBecauseTheBenchIgnoredIt() {
        val (code, _, stderr) = run("--cache-root", "/nonexistent")
        assertEquals(2, code)
        assertTrue("unknown argument '--cache-root'" in stderr, stderr)
    }
}
