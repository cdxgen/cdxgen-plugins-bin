package io.cdxgen.kosi.front

import com.intellij.mock.MockProject
import com.intellij.openapi.Disposable
import com.intellij.openapi.util.Disposer
import com.intellij.openapi.vfs.VirtualFileManager
import com.intellij.psi.PsiErrorElement
import com.intellij.psi.PsiRecursiveElementWalkingVisitor
import com.intellij.psi.PsiElementFinder
import com.intellij.psi.PsiManager
import com.intellij.psi.PsiNameHelper
import com.intellij.psi.impl.PsiNameHelperImpl
import com.intellij.psi.augment.PsiAugmentProvider
import org.jetbrains.kotlin.analysis.api.standalone.StandaloneAnalysisAPISession
import org.jetbrains.kotlin.analysis.api.standalone.buildStandaloneAnalysisAPISession
import org.jetbrains.kotlin.analysis.project.structure.builder.KaModuleContainerBuilder
import org.jetbrains.kotlin.analysis.project.structure.builder.buildKtLibraryModule
import org.jetbrains.kotlin.analysis.project.structure.builder.buildKtSdkModule
import org.jetbrains.kotlin.analysis.project.structure.builder.buildKtSourceModule
import com.intellij.psi.PsiFile
import org.jetbrains.kotlin.CoreEnvironmentDeprecation
import org.jetbrains.kotlin.cli.common.messages.MessageCollector
import org.jetbrains.kotlin.config.ApiVersion
import org.jetbrains.kotlin.cli.create
import org.jetbrains.kotlin.config.CompilerConfiguration
import org.jetbrains.kotlin.cli.jvm.compiler.KotlinCoreEnvironment
import org.jetbrains.kotlin.config.LanguageVersion
import org.jetbrains.kotlin.config.LanguageVersionSettings
import org.jetbrains.kotlin.config.LanguageVersionSettingsImpl
import org.jetbrains.kotlin.psi.KtFile
import org.jetbrains.kotlin.psi.KtPsiFactory
import java.nio.file.Files
import java.nio.file.Path

/**
 * The analysis environment: one standalone Analysis API session per analysis
 * run (02-ARCHITECTURE.md §3). The session owns the unrelocated IntelliJ
 * platform application, the PSI factory used by both tiers, and — for the
 * resolved tier — the module provider built over the discovered project.
 *
 * The syntax tier uses only [parseFile]: parsing needs no classpath and no
 * JDK. The resolved tier additionally lays out KaSourceModules over the
 * discovered modules, their offline-resolved library jars and the JDK module
 * (see [ModuleProviderFactory]).
 *
 * The session registers application-level services and spawns worker threads,
 * so it must be disposed before the process analyses the next project —
 * `close()` disposes the whole tree under the run's Disposable.
 */
class AnalysisEnvironment private constructor(
    val session: StandaloneAnalysisAPISession,
    private val disposable: Disposable,
    /**
     * Collected source files the session's VFS would not open, so the caller
     * can diagnose the gap instead of quietly analysing fewer files than
     * `files[]` advertises.
     */
    val droppedSourceFiles: Int = 0,
) : AutoCloseable {

    val project = session.project

    private val psiFactory = KtPsiFactory(project, markGenerated = false)

    /**
     * Crash taxonomy: a file of several MB is not Kotlin to the
     * platform's file-type layer — it materialises as PsiPlainTextFileImpl
     * and `createFile` died with a bare ClassCastException naming two
     * classes and no action. The condition is diagnosable, so it says what
     * happened and what it means; the per-file callers degrade this file to
     * a diagnostic and keep the run.
     */
    fun parseFile(text: String): KtFile = try {
        psiFactory.createFile(text)
    } catch (e: ClassCastException) {
        throw Analyzer.AnalysisException(
            "the file text (${text.length} characters) could not be parsed as Kotlin: the platform's " +
                "file-type layer classified it as plain text, which typically means the file is several " +
                "megabytes of generated code; its declarations and usages are absent from the report",
            e,
        )
    }

    fun collectParseErrors(file: KtFile): List<PsiErrorElement> {
        val errors = mutableListOf<PsiErrorElement>()
        file.accept(object : PsiRecursiveElementWalkingVisitor() {
            override fun visitElement(element: com.intellij.psi.PsiElement) {
                if (element is PsiErrorElement) {
                    errors.add(element)
                }
                super.visitElement(element)
            }
        })
        return errors
    }

    override fun close() {
        Disposer.dispose(disposable)
    }

    companion object {
        /** A parse-only environment: the provider registers no modules. */
        fun createForSyntax(): AnalysisEnvironment =
            create { builder ->
                builder.platform = JvmPlatforms.defaultJvmPlatform
                0
            }

        /**
         * Builds the environment with the resolved tier's module provider over
         * the plan the caller derived from project discovery and offline
         * classpath resolution.
         */
        fun createForResolved(plan: ResolvedPlan): AnalysisEnvironment =
            create { builder -> ModuleProviderFactory.populate(builder, plan) }.also { environment ->
                // The Java resolver needs it for the static methods of an interface.
                (environment.project as MockProject).apply { registerService(PsiNameHelper::class.java, PsiNameHelperImpl(this)) }
                PsiElementFinder.EP.getPoint(environment.project).registerExtension(
                    KotlinLibraryClasses(PsiManager.getInstance(environment.project), plan.libraries.map { it.jar.toAbsolutePath() }.distinct().sorted()),
                    environment.disposable,
                )
            }

        /**
         * The application environment is created ONCE per process, with a
         * configuration WE control, and `getOrCreateApplicationEnvironment`
         * caches it in a static that every later session builder reuses.
         * Up to 2.4.0 this seed also pointed INTELLIJ_PLUGIN_ROOT at
         * materialized extension descriptors, because the K1 bootstrap
         * located them through a jar-location lookup that cannot work in a
         * native image. 2.4.20 registers its extension points in code
         * (KotlinCoreEnvironment.createApplicationEnvironment) and removed
         * both the lookup and the key, so only the `idea.home.path` seeding
         * remains.
         */
        @OptIn(CoreEnvironmentDeprecation::class)
        private val applicationEnvironmentSeed: Any by lazy {
            seedIdeaHomePath()
            val configuration = CompilerConfiguration.create(messageCollector = MessageCollector.NONE)
            KotlinCoreEnvironment.getOrCreateApplicationEnvironmentForProduction(
                Disposer.newDisposable("kosi application environment seed"),
                configuration,
            )
        }

        private fun create(configure: (KaModuleContainerBuilder) -> Int): AnalysisEnvironment {
            applicationEnvironmentSeed // warm/cached K1 application environment
            val disposable = Disposer.newDisposable()
            var dropped = 0
            val session = buildStandaloneAnalysisAPISession(disposable) {
                // Serialized builtins must resolve against the materialized
                // stdlib jar, not classloader URLs (unusable in images). The
                // platform registers its CLI provider during the builder's
                // construction, so swap the component before anything asks
                // for it (re-registering would be a duplicate-key error).
                val applicationPico = (application as com.intellij.mock.MockComponentManager).picoContainer
                val providerKey = org.jetbrains.kotlin.analysis.decompiler.psi.BuiltinsVirtualFileProvider::class.java.name
                applicationPico.unregisterComponent(providerKey)
                applicationPico.registerComponentInstance(
                    providerKey,
                    KosiBuiltinsVirtualFileProvider(materializedStdlibJar),
                )
                buildKtModuleProvider { dropped = configure(this) }
                addRecordMembers(application)
            }
            return AnalysisEnvironment(session, disposable, dropped)
        }

        /**
         * Adds what the compiler writes for a Java record to its members. The
         * application is shared by all sessions, so the provider is added once.
         */
        @Synchronized
        private fun addRecordMembers(application: com.intellij.openapi.application.Application) {
            val point = application.extensionArea.getExtensionPoint(PsiAugmentProvider.EP_NAME)
            if (point.extensionList.none { it is RecordMembers }) point.registerExtension(RecordMembers(), application)
        }

        /**
         * The shipped kotlin-stdlib jar (kosi-libs resource), materialized
         * ONCE per process and deleted on exit: one copy per session leaks a
         * temp jar for every analysed project.
         */
        private val materializedStdlibJar: java.nio.file.Path by lazy {
            val stream = AnalysisEnvironment::class.java.classLoader.getResourceAsStream("kosi-libs/kotlin-stdlib.jar")
                ?: error("kosi-libs/kotlin-stdlib.jar missing from the distribution")
            val target = Files.createTempFile("kosi-stdlib", ".jar")
            target.toFile().deleteOnExit()
            stream.use { input -> Files.copy(input, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING) }
            target
        }

        /**
         * Seeds `idea.home.path` for the platform's PathManager, whose own
         * installation-home derivation fails for a single fat jar or an
         * image. The mock application schedules one runnable through Swing;
         * what keeps the image off the AWT natives is `java.awt.headless`,
         * set in `main` and baked at build time for linux.
         */
        private fun seedIdeaHomePath() {
            if (System.getProperty("idea.home.path") == null) {
                val home = Files.createTempDirectory("kosi-home")
                home.toFile().deleteOnExit()
                System.setProperty("idea.home.path", home.toString())
            }
        }
    }
}

internal object JvmPlatforms {
    val defaultJvmPlatform: org.jetbrains.kotlin.platform.TargetPlatform by lazy {
        org.jetbrains.kotlin.platform.jvm.JvmPlatforms.defaultJvmPlatform
    }
}

/**
 * Everything the resolved tier needs to lay out the module provider, decided
 * by the caller (Analyzer) in plain paths and strings so no Analysis API type
 * leaks past kosi-front's boundary into report assembly.
 */
data class ResolvedPlan(
    /**
     * Absolute source files — exactly the files SourceCollector produced, so
     * the session's view matches the report's files[] (build/generated trees
     * are excluded by the collector, not re-excluded here).
     */
    val sourceFiles: List<Path>,
    /** The effective language version for the merged workspace module. */
    val languageVersion: String?,
    val apiVersion: String?,
    /** Offline-resolved classpath jars. */
    val libraries: List<ResolvedLibrary>,
    val jdkHome: Path?,
) {
    data class ResolvedLibrary(val jar: Path, val name: String)
}

/**
 * Lays out the standalone session's module provider from a [ResolvedPlan]:
 * a shared SDK module from the JDK home, one library module per classpath
 * jar (named by its coordinate, so resolution failures are attributable), and ONE
 * source module carrying every workspace source file.
 *
 * Why one merged workspace module: the builder registers dependencies at
 * build time only, so mutually-visible source modules cannot be expressed
 * (a Gradle app depending on a library sibling would not resolve into it).
 * A single module gives every workspace file visibility into every other —
 * the conservative superset the resolved tier wants — while per-module
 * attribution (modulePath, purl, declared versions) remains report-level
 * data carried by fileRelPathByAbsolute, not by the session's module split.
 */
internal object ModuleProviderFactory {

    const val WORKSPACE_MODULE_NAME = "workspace"

    /** Returns the number of source files the VFS would not open. */
    fun populate(builder: KaModuleContainerBuilder, plan: ResolvedPlan): Int {
        builder.platform = JvmPlatforms.defaultJvmPlatform

        val sdk = plan.jdkHome?.let { jdkHome ->
            builder.buildKtSdkModule {
                platform = JvmPlatforms.defaultJvmPlatform
                libraryName = "jdk:$jdkHome"
                // The image has no jrt filesystem provider (docs/KOSI.md
                // defect 3): JdkModules hands over the module image as a
                // plain zip root there, an exploded JDK as plain module
                // directories, and null on the JVM where the Analysis API's
                // own jrt route works.
                val roots = JdkModules.sdkBinaryRoots(jdkHome)
                if (roots != null) {
                    addBinaryRoots(roots)
                } else {
                    addBinaryRootsFromJdkHome(jdkHome, isJre = false)
                }
            }
        }

        val libraries = plan.libraries
            .distinctBy { it.name }
            .sortedBy { it.name }
            .map { lib ->
                builder.buildKtLibraryModule {
                    platform = JvmPlatforms.defaultJvmPlatform
                    libraryName = lib.name
                    addBinaryRoots(listOf(lib.jar))
                }
            }

        var dropped = 0
        val sourceModule = builder.buildKtSourceModule {
            platform = JvmPlatforms.defaultJvmPlatform
            moduleName = WORKSPACE_MODULE_NAME
            for (file in plan.sourceFiles.sorted()) {
                val virtual = VirtualFileManager.getInstance().refreshAndFindFileByNioPath(file)
                if (virtual == null) {
                    // Counted, not skipped silently: files[] would still list
                    // this file while resolution never saw it.
                    dropped++
                } else {
                    addSourceVirtualFile(virtual)
                }
            }
            languageVersionSettings = languageVersionSettings(plan.languageVersion, plan.apiVersion)
            for (library in libraries) addRegularDependency(library)
            sdk?.let { addRegularDependency(it) }
        }
        builder.addModule(sourceModule)
        return dropped
    }

    private fun languageVersionSettings(language: String?, api: String?): LanguageVersionSettings {
        val lang = language?.let {
            LanguageVersion.fromVersionString(it) ?: LanguageVersion.fromFullVersionString(it)
        } ?: LanguageVersion.LATEST_STABLE
        val apiVersion = api?.let { ApiVersion.parse(it) } ?: ApiVersion.parse(lang.versionString) ?: ApiVersion.LATEST
        return LanguageVersionSettingsImpl(lang, apiVersion)
    }
}
