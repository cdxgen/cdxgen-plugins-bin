package io.cdxgen.kosi.project

import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The offline resolver is the resolved tier's honesty mechanism: a
 * classpath-partial diagnostic is only as trustworthy as the scan that feeds
 * it. These tests pin the text scanning (Gradle literals, version catalogs,
 * Maven XML), the project-local locator and which jars get a purl.
 */
class ClasspathResolverTest {

    @Test
    fun scansGradleLiteralsVersionsTomlAndPom() {
        val dir = Files.createTempDirectory("kosi-cp-test")

        val gradle = dir.resolve("build.gradle.kts")
        gradle.writeText(
            """
            dependencies {
                implementation("com.google.guava:guava:33.2.0-jre")
                api("org.jetbrains.kotlinx:kotlinx-coroutines-core:${'$'}{coroutinesVersion}")
                testImplementation("junit:junit:4.13.2")
            }
            """.trimIndent(),
        )
        val scanned = ClasspathResolver.scan(gradle)
        assertEquals(
            listOf(
                ClasspathResolver.Coordinate("com.google.guava", "guava", "33.2.0-jre"),
                // A version referenced through a property is recorded version-less:
                // the locator picks the highest cached version or reports it missing.
                ClasspathResolver.Coordinate("org.jetbrains.kotlinx", "kotlinx-coroutines-core", null),
                ClasspathResolver.Coordinate("junit", "junit", "4.13.2"),
            ),
            scanned,
        )

        val toml = dir.resolve("libs.versions.toml")
        toml.writeText(
            """
            [versions]
            kotlin = "2.4.0"

            [libraries]
            kotlin-stdlib = { module = "org.jetbrains.kotlin:kotlin-stdlib", version.ref = "kotlin" }
            """.trimIndent(),
        )
        assertEquals(
            // A version.ref that resolves against [versions] yields the
            // resolved version — previously this scanned version-less and
            // the locator guessed the highest cached version. An unresolvable
            // ref (rich versions) still yields null, pinned in
            // versionCatalogGroupMapFormAndVersionRefsAreScanned.
            listOf(ClasspathResolver.Coordinate("org.jetbrains.kotlin", "kotlin-stdlib", "2.4.0")),
            ClasspathResolver.scan(toml).filter { it.group == "org.jetbrains.kotlin" },
        )

        val pom = dir.resolve("pom.xml")
        pom.writeText(
            """
            <project>
              <dependencies>
                <dependency>
                  <groupId>org.jetbrains.kotlin</groupId>
                  <artifactId>kotlin-stdlib</artifactId>
                  <version>2.4.0</version>
                </dependency>
                <dependency>
                  <groupId>javax.servlet</groupId>
                  <artifactId>servlet-api</artifactId>
                  <scope>provided</scope>
                </dependency>
              </dependencies>
            </project>
            """.trimIndent(),
        )
        val pomDeps = ClasspathResolver.scan(pom)
        assertEquals(1, pomDeps.size, "provided scope is not a resolution target: $pomDeps")
        assertEquals("org.jetbrains.kotlin", pomDeps.first().group)
    }

    @Test
    fun locatesProjectLocalBuildOutputs() {
        val root = Files.createTempDirectory("kosi-cp-root")
        val module = root.resolve("app")
        val libs = module.resolve("build/libs")
        Files.createDirectories(libs)
        val jar = libs.resolve("app-core-1.2.0.jar")
        ZipOutputStream(Files.newOutputStream(jar)).use { zos ->
            zos.putNextEntry(ZipEntry("META-INF/MANIFEST.MF"))
            zos.write("Manifest-Version: 1.0\n".toByteArray())
            zos.closeEntry()
        }

        val found = ClasspathResolver.locate(
            ClasspathResolver.Coordinate("dev.example", "app-core", "1.2.0"),
            root,
            setOf(module),
        )
        assertNotNull(found, "build/libs jars must be locatable offline")

        val missing = ClasspathResolver.locate(
            ClasspathResolver.Coordinate("dev.example", "absent-artifact", "9.9.9"),
            root,
            setOf(module),
        )
        assertNull(missing, "an absent coordinate must stay absent")
    }

    @Test
    fun resolveReportsEveryMissingCoordinate() {
        val root = Files.createTempDirectory("kosi-cp-missing")
        val module = root.resolve("app")
        Files.createDirectories(module)
        module.resolve("build.gradle.kts").writeText(
            """
            dependencies {
                implementation("com.example.unresolvable:gone:1.0.0")
                implementation("com.example.also-gone:far:2.0.0")
            }
            """.trimIndent(),
        )
        val result = ClasspathResolver.resolve(root, emptyList(), null, listOf(module))
        assertEquals(
            listOf(
                "com.example.also-gone:far:2.0.0",
                "com.example.unresolvable:gone:1.0.0",
            ),
            result.missing,
            "every coordinate the offline resolver cannot find must be reported",
        )
        assertTrue(result.jars.isEmpty())
    }

    /**
     * A classpath file may BIND a coordinate to a committed jar
     * (`g:a:v=libs/foo.jar`). A bare coordinate resolves against the
     * machine-local Gradle cache, so a fixture pinning one was
     * machine-dependent through the classpath-partial diagnostic; the bound
     * form attaches the jar with the coordinate (maven purl, marker-visible)
     * and resolves identically on every machine. A bound jar that is missing
     * is LOUD — a pin nobody can read is a broken pin (the shape).
     */
    @Test
    fun boundCoordinateLinesResolveToTheCommittedJar() {
        val root = Files.createTempDirectory("kosi-cp-bound")
        val module = root.resolve("app")
        val libs = module.resolve("libs")
        Files.createDirectories(libs)
        val jar = libs.resolve("marker-3.2.0.jar")
        ZipOutputStream(Files.newOutputStream(jar)).use { zos ->
            zos.putNextEntry(ZipEntry("META-INF/MANIFEST.MF"))
            zos.write("Manifest-Version: 1.0\n".toByteArray())
            zos.closeEntry()
        }
        val classpathFile = module.resolve("classpath.txt")
        classpathFile.writeText(
            """
            org.springframework.boot:spring-boot-starter-actuator:3.2.0=libs/marker-3.2.0.jar
            org.springdoc:springdoc-openapi-starter-webmvc-ui:2.3.0=libs/absent.jar
            """.trimIndent() + "\n",
        )
        val result = ClasspathResolver.resolve(root, emptyList(), classpathFile, listOf(module))
        assertEquals(1, result.jars.size, "the bound jar attaches with its coordinate: ${result.jars}")
        val resolved = result.jars.first()
        assertEquals(jar, resolved.jar)
        assertEquals("pkg:maven/org.springframework.boot/spring-boot-starter-actuator@3.2.0", resolved.purl)
        assertEquals(
            ClasspathResolver.Coordinate("org.springframework.boot", "spring-boot-starter-actuator", "3.2.0"),
            resolved.coordinate,
        )
        assertEquals(
            listOf("org.springdoc:springdoc-openapi-starter-webmvc-ui:2.3.0=absent.jar"),
            result.missing,
            "a bound jar that is not on disk must be reported, never silently skipped",
        )
    }

    /**
     * Kotlin multiplatform publishing files the JVM artifact under the
     * PARENT's directory: `io.ktor:ktor-server-core` resolves for a JVM
     * consumer to `ktor-server-core-jvm-<version>.jar`, sitting in
     * `ktor-server-core/<version>/<hash>/`. Matching only the exact name
     * reported every such coordinate as unlocatable with the jar already in
     * the cache — which is all of Ktor and all of kotlinx, so a real Ktor
     * application resolved a third of its calls because its own framework
     * was missing from the classpath it had been given.
     */
    @Test
    fun locatesMultiplatformJarsFiledUnderTheParentArtifact() {
        val root = Files.createTempDirectory("kosi-cp-kmp")
        val module = root.resolve("app")
        Files.createDirectories(module)
        module.resolve("build.gradle.kts").writeText(
            """
            dependencies {
                implementation("io.example:multi-core:1.6.7")
                implementation("io.example:plain-core:1.6.7")
            }
            """.trimIndent(),
        )
        // The project-local cache, in files-2.1 layout.
        val cache = root.resolve(".gradle")
        val multi = cache.resolve("io.example/multi-core/1.6.7/abc123")
        Files.createDirectories(multi)
        writeJar(multi.resolve("multi-core-jvm-1.6.7.jar"), "io/example/multi/Api.class")
        val plain = cache.resolve("io.example/plain-core/1.6.7/def456")
        Files.createDirectories(plain)
        writeJar(plain.resolve("plain-core-1.6.7.jar"), "io/example/plain/Api.class")

        val result = ClasspathResolver.resolve(root, emptyList(), null, listOf(module))
        val names = result.jars.map { it.jar.fileName.toString() }.sorted()
        assertTrue(
            names.contains("multi-core-jvm-1.6.7.jar"),
            "the multiplatform JVM jar must be located under its parent artifact; got $names",
        )
        assertTrue(names.contains("plain-core-1.6.7.jar"), "the exactly-named jar must still be located")
        assertTrue(result.missing.isEmpty(), "nothing is missing: both jars are in the cache, got ${result.missing}")
    }

    /**
     * A neighbouring jar whose suffix is NOT a Kotlin target must not be
     * picked up: the platform-suffixed name is accepted for the suffixes
     * Kotlin's own publishing emits, never as a wildcard over the directory.
     */
    @Test
    fun ignoresNeighbouringJarsThatAreNotPlatformVariants() {
        val root = Files.createTempDirectory("kosi-cp-kmp-neg")
        val module = root.resolve("app")
        Files.createDirectories(module)
        module.resolve("build.gradle.kts").writeText(
            """dependencies { implementation("io.example:odd-core:1.0.0") }""",
        )
        val dir = root.resolve(".gradle/io.example/odd-core/1.0.0/abc123")
        Files.createDirectories(dir)
        writeJar(dir.resolve("odd-core-sources-1.0.0.jar"), "io/example/odd/Api.class")

        val result = ClasspathResolver.resolve(root, emptyList(), null, listOf(module))
        assertTrue(result.jars.isEmpty(), "a sources jar is not the artifact; got ${result.jars}")
        assertEquals(listOf("io.example:odd-core:1.0.0"), result.missing)
    }

    /** A minimal but real jar: the resolver rejects anything it cannot open. */
    private fun writeJar(path: java.nio.file.Path, entry: String) {
        ZipOutputStream(Files.newOutputStream(path)).use { zos ->
            zos.putNextEntry(ZipEntry("META-INF/MANIFEST.MF"))
            zos.write("Manifest-Version: 1.0\n".toByteArray())
            zos.closeEntry()
            zos.putNextEntry(ZipEntry(entry))
            zos.write(byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte()))
            zos.closeEntry()
        }
    }

    // ---- Gradle Module Metadata file names, and AndroidX variant siblings

    /**
     * A publisher may name its artifact file anything — `Turbine-jvm.jar`,
     * `window-core.aar` — and the `.module` beside it is the publisher's
     * own declaration of those names. noneinandroid's 266 unlocatable
     * coordinates included exactly this shape, with the jar already in the
     * cache. Gradle stores each file under its own content hash, so the
     * `.module` and the artifact it names sit in DIFFERENT hash
     * directories; the search must span the whole version directory. The
     * metadata-usage variant (kotlin-metadata) is never picked even when
     * its file is the only one present.
     */
    @Test
    fun locatesArtifactsThroughGradleModuleMetadataFileNames() {
        val root = Files.createTempDirectory("kosi-cp-gmm")
        val module = root.resolve("app")
        Files.createDirectories(module)
        module.resolve("build.gradle.kts").writeText(
            """
            dependencies {
                implementation("io.example:turbine:1.2.0")
                implementation("io.example:meta-only:1.2.0")
            }
            """.trimIndent(),
        )
        // turbine: the .module in hash A declares Turbine-jvm.jar, which
        // lives in hash B; the metadata-usage variant declares a metadata
        // jar that ALSO exists — the java-api file must win.
        val metaDir = root.resolve(".gradle/io.example/turbine/1.2.0/aaaa")
        Files.createDirectories(metaDir)
        metaDir.resolve("turbine-1.2.0.module").writeText(
            """
            {
              "formatVersion": "1.1",
              "module": { "org.gradle.module": "io.example:turbine:1.2.0" },
              "variants": [
                {
                  "name": "jvmApiElements-published",
                  "attributes": { "org.gradle.usage": "java-api" },
                  "files": [ { "name": "Turbine-jvm.jar", "url": "Turbine-jvm.jar", "size": 1 } ]
                },
                {
                  "name": "metadataApiElements",
                  "attributes": { "org.gradle.usage": "kotlin-metadata" },
                  "files": [ { "name": "turbine-metadata-1.2.0.jar", "url": "x", "size": 1 } ]
                }
              ]
            }
            """.trimIndent(),
        )
        val jarDir = root.resolve(".gradle/io.example/turbine/1.2.0/bbbb")
        Files.createDirectories(jarDir)
        writeJar(jarDir.resolve("Turbine-jvm.jar"), "app/cash/turbine/TurbineKt.class")
        writeJar(jarDir.resolve("turbine-metadata-1.2.0.jar"), "META-INF/turbine.kotlin_module")

        // meta-only: the single declared file belongs to a kotlin-metadata
        // usage variant — not a binary root, so the coordinate is missing.
        val metaOnly = root.resolve(".gradle/io.example/meta-only/1.2.0/aaaa")
        Files.createDirectories(metaOnly)
        metaOnly.resolve("meta-only-1.2.0.module").writeText(
            """
            {
              "formatVersion": "1.1",
              "variants": [
                {
                  "name": "metadataApiElements",
                  "attributes": { "org.gradle.usage": "kotlin-metadata" },
                  "files": [ { "name": "meta-only-metadata-1.2.0.jar", "url": "x", "size": 1 } ]
                }
              ]
            }
            """.trimIndent(),
        )
        writeJar(metaOnly.resolve("meta-only-metadata-1.2.0.jar"), "META-INF/m.kotlin_module")

        val result = ClasspathResolver.resolve(root, emptyList(), null, listOf(module))
        val turbine = result.jars.firstOrNull { it.coordinate?.artifact == "turbine" }
        assertEquals(
            "Turbine-jvm.jar",
            turbine?.jar?.fileName?.toString(),
            "the metadata-declared file name is located across hash dirs, got ${result.jars.map { it.jar.fileName }}",
        )
        assertTrue(
            result.missing.contains("io.example:meta-only:1.2.0"),
            "a metadata-only variant's jar is not a binary root; missing=${result.missing}",
        )
    }

    /**
     * AndroidX multiplatform publishing: the SAME API ships under sibling
     * variant modules (`anim`, `anim-android` AAR, `anim-desktop`,
     * `anim-jvmstubs`). A variant whose binary was never downloaded —
     * the alpha/beta AndroidX builds in nowinandroid's classpath — is
     * still locatable through a sibling that WAS. The sibling chain only
     * strips/extends the known variant suffixes: a DIFFERENT library in
     * the same group is never picked up (the negative half).
     */
    @Test
    fun locatesAndroidxVariantSiblingsWhenTheDeclaredVariantHasNoBinary() {
        val root = Files.createTempDirectory("kosi-cp-sib")
        val module = root.resolve("app")
        Files.createDirectories(module)
        module.resolve("build.gradle.kts").writeText(
            """
            dependencies {
                implementation("io.example:anim-android:1.0.0")
                implementation("io.example:unrelated-lib:1.0.0")
            }
            """.trimIndent(),
        )
        // anim-android carries only metadata; the jvmstubs sibling has the jar.
        val android = root.resolve(".gradle/io.example/anim-android/1.0.0/aaaa")
        Files.createDirectories(android)
        android.resolve("anim-android-1.0.0.module").writeText(
            """
            { "formatVersion": "1.1", "variants": [
                { "name": "androidApiElements", "attributes": { "org.gradle.usage": "java-api" },
                  "files": [ { "name": "anim-android-1.0.0.aar", "url": "x", "size": 1 } ] } ] }
            """.trimIndent(),
        )
        val stubs = root.resolve(".gradle/io.example/anim-jvmstubs/1.0.0/bbbb")
        Files.createDirectories(stubs)
        writeJar(stubs.resolve("anim-jvmstubs-1.0.0.jar"), "io/example/anim/AnimatedVisibilityKt.class")

        val result = ClasspathResolver.resolve(root, emptyList(), null, listOf(module))
        val anim = result.jars.firstOrNull { it.coordinate?.artifact == "anim-android" }
        assertEquals(
            "anim-jvmstubs-1.0.0.jar",
            anim?.jar?.fileName?.toString(),
            "the declared variant's sibling supplies the binary, got ${result.jars.map { it.jar.fileName }}",
        )
        // The sibling never widens to a different library of the same group.
        assertTrue(
            result.missing.contains("io.example:unrelated-lib:1.0.0"),
            "a same-group library with a different base is NOT a variant sibling; missing=${result.missing}",
        )
    }

    // ---- the acquisition strategy chain ---------------------------------

    private fun writePlainJar(path: java.nio.file.Path) = writeJar(path, "io/example/x/Api.class")

    /**
     * A flag-less run discovers a `classpath.txt` at the analysed root — the
     * warmed-corpus convention — and the report vocabulary names the FILE
     * strategy as the producer. Restore-proof: previously, there was no file
     * strategy at all, so the same tree fell straight to the offline scan,
     * attached nothing, and reported a clean classpath-less run.
     */
    @Test
    fun autoDiscoversAClasspathFileAtTheAnalysedRoot() {
        val root = Files.createTempDirectory("kosi-cp-file")
        Files.createDirectories(root.resolve("libs"))
        writePlainJar(root.resolve("libs/pinned-1.0.jar"))
        root.resolve("classpath.txt").writeText("libs/pinned-1.0.jar\n")

        val result = ClasspathResolver.resolve(root, emptyList(), null, listOf(root))
        assertEquals("file", result.strategy)
        assertEquals(1, result.jars.size, "the discovered classpath.txt attaches its jar: ${result.jars}")
        // file fires, so the chain stops: only file is attempted.
        assertEquals(listOf("file"), result.attempts.map { it.strategy })
    }

    /** An Eclipse `.classpath` names jars by project-relative path. */
    @Test
    fun eclipseClasspathEntriesAttachRelativeToTheRoot() {
        val root = Files.createTempDirectory("kosi-cp-eclipse")
        Files.createDirectories(root.resolve("vendor"))
        writePlainJar(root.resolve("vendor/lib-2.0.jar"))
        root.resolve(".classpath").writeText(
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <classpath>
                <classpathentry kind="src" path="src"/>
                <classpathentry kind="lib" path="vendor/lib-2.0.jar"/>
                <classpathentry kind="lib" path="vendor/absent.jar"/>
                <classpathentry kind="output" path="bin"/>
            </classpath>
            """.trimIndent(),
        )

        val result = ClasspathResolver.resolve(root, emptyList(), null, listOf(root))
        assertEquals("file", result.strategy)
        assertEquals(listOf("lib-2.0.jar"), result.jars.map { it.jar.fileName.toString() })
        assertEquals(listOf("vendor/absent.jar"), result.missing, "a lib entry with no jar on disk is reported, never skipped")
    }

    /**
     * The files discovery reads belong to the analysed project, so a jar they
     * name outside the root and the user's caches is never attached, whether
     * it is named by an absolute path, a `..` path or a symbolic link. Such an
     * entry is recorded exactly like one that does not exist, so `missing`
     * does not reveal which outside paths are present.
     */
    @Test
    fun discoveredEntriesOutsideTheRootAreNotAttached() {
        val outside = Files.createTempDirectory("kosi-cp-host")
        writePlainJar(outside.resolve("host-1.0.jar"))
        val root = Files.createTempDirectory("kosi-cp-confined")
        Files.createDirectories(root.resolve("libs"))
        writePlainJar(root.resolve("libs/inside-1.0.jar"))
        Files.createSymbolicLink(root.resolve("linked.jar"), outside.resolve("host-1.0.jar"))
        val dotDot = root.relativize(outside.resolve("host-1.0.jar"))
        root.resolve("classpath.txt").writeText(
            listOf(
                "libs/inside-1.0.jar",
                outside.resolve("host-1.0.jar").toString(),
                outside.resolve("absent.jar").toString(),
                dotDot.toString(),
                "linked.jar",
                "io.example:bound:1.0=${outside.resolve("host-1.0.jar")}",
            ).joinToString("\n", postfix = "\n"),
        )

        val result = ClasspathResolver.resolve(root, emptyList(), null, listOf(root))
        assertEquals("file", result.strategy)
        assertEquals(listOf("inside-1.0.jar"), result.jars.map { it.jar.fileName.toString() })
        assertEquals(
            listOf("absent.jar", "host-1.0.jar", "io.example:bound:1.0=host-1.0.jar", "linked.jar"),
            result.missing,
        )

        val eclipse = Files.createTempDirectory("kosi-cp-confined-eclipse")
        eclipse.resolve(".classpath").writeText(
            """<classpath><classpathentry kind="lib" path="${outside.resolve("host-1.0.jar")}"/></classpath>""",
        )
        val eclipseResult = ClasspathResolver.resolve(eclipse, emptyList(), null, listOf(eclipse))
        assertTrue(eclipseResult.jars.isEmpty(), "an Eclipse lib entry outside the root attached: ${eclipseResult.jars}")

        val jarDir = Files.createTempDirectory("kosi-cp-confined-libs")
        Files.createDirectories(jarDir.resolve("libs"))
        Files.createSymbolicLink(jarDir.resolve("libs/host-1.0.jar"), outside.resolve("host-1.0.jar"))
        val jarDirResult = ClasspathResolver.resolve(
            jarDir, emptyList(), null, listOf(jarDir),
            strategy = io.cdxgen.kosi.schema.ClasspathStrategy.JARS,
        )
        assertTrue(jarDirResult.jars.isEmpty(), "a libs/ link to a jar outside the root attached: ${jarDirResult.jars}")
    }

    private fun environmentOf(vararg pairs: Pair<String, String>): ClasspathResolver.Environment {
        val values = mapOf(*pairs)
        return ClasspathResolver.Environment { values[it] }
    }

    /**
     * A custom `GRADLE_USER_HOME` is a Gradle cache like `~/.gradle`: the
     * cache strategy finds a coordinate there, and a discovered path into it
     * attaches. Without the variable the same jar is outside every allowed
     * directory and is reported missing.
     */
    @Test
    fun aCustomGradleUserHomeCacheIsSearchedAndAllowed() {
        val gradleHome = Files.createTempDirectory("kosi-cp-gradle-home")
        val cached = gradleHome.resolve("caches/modules-2/files-2.1/io.example/cached/1.0/abcd/cached-1.0.jar")
        Files.createDirectories(cached.parent)
        writePlainJar(cached)

        val cacheRoot = Files.createTempDirectory("kosi-cp-gradle-home-cache")
        cacheRoot.resolve("build.gradle.kts").writeText(
            """dependencies { implementation("io.example:cached:1.0") }""",
        )
        val env = environmentOf("GRADLE_USER_HOME" to gradleHome.toString())
        val found = ClasspathResolver.resolve(cacheRoot, emptyList(), null, listOf(cacheRoot), environment = env)
        assertEquals("cache", found.strategy)
        assertEquals(listOf("cached-1.0.jar"), found.jars.map { it.jar.fileName.toString() })
        val notFound = ClasspathResolver.resolve(
            cacheRoot, emptyList(), null, listOf(cacheRoot), environment = environmentOf(),
        )
        assertTrue(notFound.jars.isEmpty(), "found without GRADLE_USER_HOME: ${notFound.jars}")
        assertEquals(listOf("io.example:cached:1.0"), notFound.missing)

        val fileRoot = Files.createTempDirectory("kosi-cp-gradle-home-file")
        fileRoot.resolve("classpath.txt").writeText(cached.toString() + "\n")
        val listed = ClasspathResolver.resolve(fileRoot, emptyList(), null, listOf(fileRoot), environment = env)
        assertEquals(listOf("cached-1.0.jar"), listed.jars.map { it.jar.fileName.toString() })
        val refused = ClasspathResolver.resolve(
            fileRoot, emptyList(), null, listOf(fileRoot), environment = environmentOf(),
        )
        assertTrue(refused.jars.isEmpty(), "attached without GRADLE_USER_HOME: ${refused.jars}")
    }

    /**
     * SDK jars and operator-named directories attach when a discovered file
     * lists them: the Android SDK's `platforms` and `build-tools`,
     * `JAVA_HOME`, `--classpath-root` and `KOSI_CLASSPATH_ROOTS`. A jar
     * elsewhere in the SDK, or anywhere else, stays missing, and a
     * filesystem root named as a root admits nothing.
     */
    @Test
    fun sdkJavaHomeAndOperatorRootsAreAllowed() {
        val sdk = Files.createTempDirectory("kosi-cp-sdk")
        val platformJar = sdk.resolve("platforms/android-34/android.jar")
        val toolsJar = sdk.resolve("build-tools/34.0.0/core-lambda-stubs.jar")
        val sdkOther = sdk.resolve("extras/other-1.0.jar")
        val legacySdk = Files.createTempDirectory("kosi-cp-sdk-root")
        val legacyJar = legacySdk.resolve("platforms/android-21/android-21.jar")
        val javaHome = Files.createTempDirectory("kosi-cp-java-home")
        val jdkJar = javaHome.resolve("lib/jrt-fs.jar")
        val flagRoot = Files.createTempDirectory("kosi-cp-flag-root")
        val flagJar = flagRoot.resolve("flag-1.0.jar")
        val envRoot = Files.createTempDirectory("kosi-cp-env-root")
        val envJar = envRoot.resolve("env-1.0.jar")
        val outside = Files.createTempDirectory("kosi-cp-not-a-root")
        val outsideJar = outside.resolve("outside-1.0.jar")
        for (jar in listOf(platformJar, toolsJar, sdkOther, legacyJar, jdkJar, flagJar, envJar, outsideJar)) {
            Files.createDirectories(jar.parent)
            writePlainJar(jar)
        }
        val root = Files.createTempDirectory("kosi-cp-sdk-project")
        root.resolve("classpath.txt").writeText(
            listOf(platformJar, toolsJar, sdkOther, legacyJar, jdkJar, flagJar, envJar, outsideJar)
                .joinToString("\n", postfix = "\n"),
        )
        val separator = java.io.File.pathSeparator
        val env = environmentOf(
            "ANDROID_HOME" to sdk.toString(),
            "ANDROID_SDK_ROOT" to legacySdk.toString(),
            "JAVA_HOME" to javaHome.toString(),
            "KOSI_CLASSPATH_ROOTS" to listOf(envRoot.toString(), "relative/dir", "").joinToString(separator),
        )

        val result = ClasspathResolver.resolve(
            root, emptyList(), null, listOf(root),
            extraRoots = listOf(flagRoot),
            environment = env,
        )
        assertEquals("file", result.strategy)
        assertEquals(
            listOf("android-21.jar", "android.jar", "core-lambda-stubs.jar", "env-1.0.jar", "flag-1.0.jar", "jrt-fs.jar"),
            result.jars.map { it.jar.fileName.toString() }.sorted(),
        )
        assertEquals(listOf("other-1.0.jar", "outside-1.0.jar"), result.missing)

        val filesystemRoot = outside.root
        val widened = ClasspathResolver.resolve(
            root, emptyList(), null, listOf(root),
            extraRoots = listOf(filesystemRoot),
            environment = environmentOf("KOSI_CLASSPATH_ROOTS" to filesystemRoot.toString()),
        )
        assertTrue(widened.jars.isEmpty(), "a filesystem root admitted jars: ${widened.jars}")
    }

    /** The operator's own flags are taken as given, wherever they point. */
    @Test
    fun explicitClasspathFileEntriesOutsideTheRootStillAttach() {
        val outside = Files.createTempDirectory("kosi-cp-shared")
        writePlainJar(outside.resolve("shared-1.0.jar"))
        val root = Files.createTempDirectory("kosi-cp-explicit-file")
        val file = root.resolve("classpath.txt")
        file.writeText(outside.resolve("shared-1.0.jar").toString() + "\n")

        val result = ClasspathResolver.resolve(root, emptyList(), file, listOf(root))
        assertEquals("explicit", result.strategy)
        assertEquals(listOf("shared-1.0.jar"), result.jars.map { it.jar.fileName.toString() })
    }

    /**
     * A `libs/` directory at the root or a module attaches as the JARS
     * strategy — the Android convention for plain vendored jars.
     */
    @Test
    fun jarDirectoriesAttachWhenNoClasspathFileExists() {
        val root = Files.createTempDirectory("kosi-cp-jars")
        val module = root.resolve("app")
        Files.createDirectories(module.resolve("libs"))
        writePlainJar(module.resolve("libs/vendored-1.0.jar"))
        writePlainJar(module.resolve("libs/vendored-1.0-sources.jar"))

        val result = ClasspathResolver.resolve(root, emptyList(), null, listOf(root, module))
        assertEquals("jars", result.strategy)
        assertEquals(
            listOf("vendored-1.0.jar"),
            result.jars.map { it.jar.fileName.toString() },
            "sources jars are never attached",
        )
    }

    /**
     * Forcing a strategy runs EXACTLY that one — the flag is how a test (or
     * a user) measures a single mechanism with no fall-through, and the
     * attempts list proves which strategies ran.
     */
    @Test
    fun forcedStrategyRunsExactlyOneMechanism() {
        val root = Files.createTempDirectory("kosi-cp-forced")
        Files.createDirectories(root.resolve("libs"))
        writePlainJar(root.resolve("libs/vendored-1.0.jar"))
        root.resolve("classpath.txt").writeText("libs/vendored-1.0.jar\n")
        root.resolve("build.gradle.kts").writeText(
            """dependencies { implementation("io.example:missing-core:1.0.0") }""",
        )

        val forcedCache = ClasspathResolver.resolve(
            root, emptyList(), null, listOf(root),
            strategy = io.cdxgen.kosi.schema.ClasspathStrategy.CACHE,
        )
        assertEquals(listOf("cache"), forcedCache.attempts.map { it.strategy })
        assertTrue(forcedCache.jars.isEmpty(), "nothing is in any cache; got ${forcedCache.jars}")
        assertEquals(listOf("io.example:missing-core:1.0.0"), forcedCache.missing)

        val forcedJars = ClasspathResolver.resolve(
            root, emptyList(), null, listOf(root),
            strategy = io.cdxgen.kosi.schema.ClasspathStrategy.JARS,
        )
        assertEquals(listOf("jars"), forcedJars.attempts.map { it.strategy })
        assertEquals("jars", forcedJars.strategy)

        val forcedNone = ClasspathResolver.resolve(
            root, emptyList(), null, listOf(root),
            strategy = io.cdxgen.kosi.schema.ClasspathStrategy.NONE,
        )
        assertEquals("none", forcedNone.strategy)
        assertTrue(forcedNone.attempts.isEmpty(), "none runs nothing")
        assertTrue(forcedNone.jars.isEmpty())
    }

    /**
     * A tree where nothing fires reports `none` EXPLICITLY, with every
     * discovery attempt recorded — the state was: a classpath-less run
     * that read as a clean one.
     */
    @Test
    fun nothingAttachingReportsNoneExplicitlyWithEveryAttempt() {
        val root = Files.createTempDirectory("kosi-cp-none")
        Files.createDirectories(root)

        val result = ClasspathResolver.resolve(root, emptyList(), null, listOf(root))
        assertEquals("none", result.strategy)
        assertEquals(0, result.jars.size)
        assertEquals(
            listOf("file", "jars", "cache"),
            result.attempts.map { it.strategy },
            "the full discovery chain ran and every attempt is recorded",
        )
        assertTrue(result.attempts.all { it.jars == 0 })
        assertTrue(result.attempts.all { it.note != null }, "each attempt says what it looked at")
    }

    /**
     * Explicit flags are AUTHORITATIVE: a classpath.txt at the root does not
     * merge into a flagged run, and a flagged run never falls through to
     * discovery (flags say exactly what the classpath is).
     */
    @Test
    fun explicitFlagsDoNotFallThroughToDiscovery() {
        val root = Files.createTempDirectory("kosi-cp-explicit")
        Files.createDirectories(root.resolve("libs"))
        writePlainJar(root.resolve("libs/discovered-1.0.jar"))
        root.resolve("classpath.txt").writeText("libs/discovered-1.0.jar\n")
        writePlainJar(root.resolve("flagged-9.9.jar"))

        val result = ClasspathResolver.resolve(
            root, listOf(root.resolve("flagged-9.9.jar")), null, listOf(root),
        )
        assertEquals(listOf("explicit"), result.attempts.map { it.strategy })
        assertEquals(listOf("flagged-9.9.jar"), result.jars.map { it.jar.fileName.toString() })
    }

    /**
     * A version catalog's `group`/`name` map form — the spelling `exposed`
     * declares its ENTIRE dependency set in — is one of the two forms
     * Gradle's catalog documentation shows, and found the scanner read
     * neither it nor the `[versions]` alias its `version.ref` points at.
     * Restore-proof: with the map form unscanned, exposed's cache strategy
     * attached ZERO jars against a tree full of declarations.
     */
    @Test
    fun versionCatalogGroupMapFormAndVersionRefsAreScanned() {
        val toml = Files.createTempFile("kosi-cp-toml", ".versions.toml")
        toml.writeText(
            """
            [versions]
            kotlin = "2.1.0"
            coroutines = { strictly = "[1.9, 2.0[", prefer = "1.9.0" }

            [libraries]
            kotlin-stdlib = { group = "org.jetbrains.kotlin", name = "kotlin-stdlib", version.ref = "kotlin" }
            coroutines-core = { group = "org.jetbrains.kotlinx", name = "kotlinx-coroutines-core", version.ref = "coroutines" }
            short-form = "org.slf4j:slf4j-api:2.0.13"
            module-form = { module = "io.ktor:ktor-server-core", version.ref = "kotlin" }
            """.trimIndent(),
        )
        val scanned = ClasspathResolver.scan(toml)
        assertEquals(
            ClasspathResolver.Coordinate("org.jetbrains.kotlin", "kotlin-stdlib", "2.1.0"),
            scanned.first { it.artifact == "kotlin-stdlib" },
            "group/name map form with a resolvable version.ref",
        )
        assertEquals(
            ClasspathResolver.Coordinate("org.jetbrains.kotlinx", "kotlinx-coroutines-core", null),
            scanned.first { it.artifact == "kotlinx-coroutines-core" },
            "a rich (non-literal) version yields a version-less coordinate, never a guess",
        )
        assertEquals(
            ClasspathResolver.Coordinate("org.slf4j", "slf4j-api", "2.0.13"),
            scanned.first { it.artifact == "slf4j-api" },
        )
        assertEquals(
            ClasspathResolver.Coordinate("io.ktor", "ktor-server-core", "2.1.0"),
            scanned.first { it.artifact == "ktor-server-core" },
            "module map form with a version.ref",
        )
    }

    /**
     * A repo whose root has no build file but whose dependencies live in
     * NESTED independent builds (`koin`: `projects/` carries its own
     * settings.gradle) — the cache scan falls back to the nested build
     * files instead of reporting `none` against a tree full of
     * declarations. The fallback only fires when the primary scan found
     * nothing, so a normal repo's nested samples never merge in.
     */
    @Test
    fun nestedIndependentBuildsAreScannedWhenTheRootDeclaresNothing() {
        val root = Files.createTempDirectory("kosi-cp-nested")
        val build = root.resolve("projects")
        Files.createDirectories(build)
        build.resolve("settings.gradle.kts").writeText("""include("core")""")
        build.resolve("build.gradle.kts").writeText(
            """dependencies { implementation("org.koin:koin-core:3.5.6") }""",
        )

        val result = ClasspathResolver.resolve(root, emptyList(), null, listOf(root))
        val cache = result.attempts.first { it.strategy == "cache" }
        assertTrue(
            cache.note!!.startsWith("1 coordinate(s)") && cache.note.contains("nested"),
            "the nested fallback scanned the one declaration: ${cache.note}",
        )
        // Whether it attaches is machine-cache-dependent; that it was SEEN
        // is not: the coordinate is attached or reported missing.
        assertTrue(
            result.jars.any { it.coordinate?.toString() == "org.koin:koin-core:3.5.6" } ||
                result.missing.contains("org.koin:koin-core:3.5.6"),
            "the nested declaration is either attached or missing, never invisible; missing=${result.missing}",
        )
    }

    // ---- exact versions ------------------------------------------------------

    @Test
    fun catalogLibrariesKeepUndottedGroupsAndTheirOwnVersions() {
        val toml = Files.createTempFile("kosi-cp-toml", ".versions.toml")
        toml.writeText(
            """
            [versions]
            io = "2.6"
            major = "4"

            [libraries]
            short = "junit:junit:4.13.2"
            module-literal = { module = "com.squareup.okhttp3:okhttp", version = "4.9.1" }
            module-ref = { module = "commons-io:commons-io", version.ref = "io" }
            map-literal = { group = "commons-fileupload", name = "commons-fileupload", version = "1.4" }
            one-number = { module = "g:a", version.ref = "major" }
            dynamic = { module = "g:b", version = "1.+" }
            build-number = { module = "g:d", version = "1.0+7" }
            none = { module = "g:c" }
            """.trimIndent(),
        )
        assertEquals(
            listOf(
                "junit:junit:4.13.2",
                "com.squareup.okhttp3:okhttp:4.9.1",
                "commons-io:commons-io:2.6",
                "commons-fileupload:commons-fileupload:1.4",
                "g:a:4",
                "g:b:?",
                "g:d:1.0+7",
                "g:c:?",
            ),
            ClasspathResolver.scan(toml).map { it.toString() },
        )
    }

    @Test
    fun pomVersionsComeFromPropertiesAndManagedDependencies() {
        val root = Files.createTempDirectory("kosi-cp-pom")
        val module = Files.createDirectories(root.resolve("app"))
        root.resolve("pom.xml").writeText(
            """
            <project>
              <groupId>dev.example</groupId><artifactId>parent</artifactId><version>9</version>
              <properties>
                <jackson.version>2.9.8</jackson.version>
                <yaml.version>1.0</yaml.version>
                <spring.version>${'$'}{spring.line}.0</spring.version>
                <spring.line>5.3</spring.line>
              </properties>
              <dependencyManagement><dependencies>
                <dependency><groupId>org.managed</groupId><artifactId>lib</artifactId><version>3.1</version></dependency>
              </dependencies></dependencyManagement>
            </project>
            """.trimIndent(),
        )
        fun dependency(group: String, artifact: String, version: String?) =
            "<dependency><groupId>$group</groupId><artifactId>$artifact</artifactId>" +
                version?.let { "<version>$it</version>" }.orEmpty() + "</dependency>"
        module.resolve("pom.xml").writeText(
            """
            <project>
              <parent><groupId>dev.example</groupId><artifactId>parent</artifactId><version>9</version></parent>
              <artifactId>app</artifactId>
              <properties><yaml.version>1.26</yaml.version></properties>
              <dependencies>
                ${dependency("com.jackson", "databind", "\${jackson.version}")}
                ${dependency("org.yaml", "snakeyaml", "\${yaml.version}")}
                ${dependency("org.spring", "web", "\${spring.version}")}
                ${dependency("\${project.groupId}", "core", "\${project.version}")}
                ${dependency("org.managed", "lib", null)}
                ${dependency("org.unset", "lib", "\${nowhere}")}
                ${dependency("org.range", "lib", "[1.0,2.0)")}
              </dependencies>
            </project>
            """.trimIndent(),
        )
        assertEquals(
            listOf(
                "com.jackson:databind:2.9.8",
                "org.yaml:snakeyaml:1.26",
                "org.spring:web:5.3.0",
                "dev.example:core:9",
                "org.managed:lib:3.1",
                "org.unset:lib:?",
                "org.range:lib:?",
            ),
            ClasspathResolver.scan(module.resolve("pom.xml"), listOf(module.resolve("pom.xml"), root.resolve("pom.xml")))
                .map { it.toString() },
        )
    }

    /** The jar of an unstated version is analysed, but the report must not name a version it guessed. */
    @Test
    fun aJarOfAnUnstatedVersionIsReportedAndItsPurlHasNoVersion() {
        val root = Files.createTempDirectory("kosi-cp-unknown")
        root.resolve("build.gradle.kts").writeText(
            """
            val v = "1.0"
            dependencies {
                implementation("io.example:guessed:${'$'}v")
                implementation("io.example:stated:1.0")
                implementation("io.example:stated:${'$'}v")
            }
            """.trimIndent(),
        )
        for ((artifact, version) in listOf("guessed" to "1.0", "guessed" to "2.0", "stated" to "1.0", "stated" to "2.0")) {
            val dir = Files.createDirectories(root.resolve(".gradle/io.example/$artifact/$version/abc"))
            writeJar(dir.resolve("$artifact-$version.jar"), "io/example/$artifact/Api.class")
        }

        val result = ClasspathResolver.resolve(root, emptyList(), null, listOf(root))
        assertEquals(
            mapOf("guessed-2.0.jar" to "pkg:maven/io.example/guessed", "stated-1.0.jar" to "pkg:maven/io.example/stated@1.0"),
            result.jars.associate { it.jar.fileName.toString() to it.purl },
        )
        assertEquals(listOf("io.example:guessed (analysed 2.0)"), result.unknownVersions)
        assertTrue(result.missing.isEmpty())
    }

    /** A jar given by path has a purl only when its place in a cache names the component. */
    @Test
    fun jarsGivenByPathTakeTheirPurlFromTheCacheLayout() {
        val root = Files.createTempDirectory("kosi-cp-paths")
        val expected = mapOf(
            "modules-2/files-2.1/org.a/lib/1.0/abc/lib-1.0.jar" to "pkg:maven/org.a/lib@1.0",
            "repository/org/b/lib/2.0/lib-2.0.jar" to "pkg:maven/org.b/lib@2.0",
            ".m2/repository/org/repository/c/lib/2.1/lib-2.1.jar" to "pkg:maven/org.repository.c/lib@2.1",
            "repository/org/repository/d/lib/2.2/lib-2.2.jar" to "",
            "vendored/lib-3.0.jar" to "",
        )
        val jars = expected.keys.map { root.resolve(it) }
        for (jar in jars) {
            Files.createDirectories(jar.parent)
            writePlainJar(jar)
        }
        val result = ClasspathResolver.resolve(root, jars, null, listOf(root))
        assertEquals(expected, result.jars.associate { root.relativize(it.jar).toString().replace('\\', '/') to it.purl })
    }
}
