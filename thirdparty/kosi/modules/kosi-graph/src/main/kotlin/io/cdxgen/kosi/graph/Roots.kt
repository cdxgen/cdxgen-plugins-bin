package io.cdxgen.kosi.graph

import io.cdxgen.kosi.kir.AndroidComponents
import io.cdxgen.kosi.kir.DiStereotypes
import io.cdxgen.kosi.schema.Diagnostic
import io.cdxgen.kosi.schema.DiagnosticCodes
import io.cdxgen.kosi.schema.Position
import io.cdxgen.kosi.schema.RootScope
import io.cdxgen.kosi.schema.Severity

/**
 * Root selection (02-ARCHITECTURE.md §5). A root is always a WORKSPACE node:
 * `main` is a `main` function the JVM can start, `exported` is the public API
 * (local, non-synthetic, visibility public or protected — the two
 * visibilities a library consumer can name), `handlers` is framework
 * registration (RESOLVED annotation FQNs matched in pattern notation, never
 * short-name matched, and overrides of a framework's handler interface),
 * `tests` and `android` are the source-tree and
 * component-subtype conventions, `symbol:` a regex over canonical names.
 */
internal object Roots {

    /**
     * Framework registration patterns (suffix segment match on RESOLVED
     * annotation FQNs). This is the annotation-driven set; DSL-routed and
     * manifest-declared handlers are the endpoint work and deliberately not
     * approximated here.
     */
    private val FRAMEWORK_ANNOTATIONS = listOf(
        // Spring family
        "org.springframework.web.bind.annotation.RestController",
        "org.springframework.web.bind.annotation.ControllerAdvice",
        "org.springframework.web.bind.annotation.RestControllerAdvice",
        "org.springframework.web.bind.annotation.ExceptionHandler",
        "org.springframework.web.bind.annotation.InitBinder",
        "org.springframework.web.bind.annotation.ModelAttribute",
        "org.springframework.stereotype.Controller",
        "org.springframework.web.bind.annotation.RequestMapping",
        "org.springframework.web.bind.annotation.GetMapping",
        "org.springframework.web.bind.annotation.PostMapping",
        "org.springframework.web.bind.annotation.PutMapping",
        "org.springframework.web.bind.annotation.DeleteMapping",
        "org.springframework.web.bind.annotation.PatchMapping",
        "org.springframework.messaging.handler.annotation.MessageMapping",
        "org.springframework.messaging.simp.annotation.SubscribeMapping",
        "org.springframework.kafka.annotation.KafkaListener",
        "org.springframework.jms.annotation.JmsListener",
        "org.springframework.amqp.rabbit.annotation.RabbitListener",
        "org.springframework.scheduling.annotation.Scheduled",
        "org.springframework.context.event.EventListener",
        "org.springframework.transaction.event.TransactionalEventListener",
        "org.springframework.context.annotation.Bean",
        // The life of an object that a container manages
        "jakarta.annotation.PostConstruct",
        "jakarta.annotation.PreDestroy",
        "javax.annotation.PostConstruct",
        "javax.annotation.PreDestroy",
        // JAX-RS / Jakarta REST
        "jakarta.ws.rs.Path",
        "jakarta.ws.rs.GET",
        "jakarta.ws.rs.POST",
        "jakarta.ws.rs.PUT",
        "jakarta.ws.rs.DELETE",
        "jakarta.ws.rs.PATCH",
        "jakarta.ws.rs.HEAD",
        "jakarta.ws.rs.OPTIONS",
        "javax.ws.rs.Path",
        "javax.ws.rs.GET",
        "javax.ws.rs.POST",
        "javax.ws.rs.PUT",
        "javax.ws.rs.DELETE",
        "javax.ws.rs.PATCH",
        "javax.ws.rs.HEAD",
        "javax.ws.rs.OPTIONS",
        // Micronaut
        "io.micronaut.http.annotation.Controller",
        "io.micronaut.http.annotation.Get",
        "io.micronaut.http.annotation.Post",
        "io.micronaut.http.annotation.Put",
        "io.micronaut.http.annotation.Delete",
        "io.micronaut.http.annotation.Patch",
    )

    private val SERVLET_METHODS = setOf("service", "doGet", "doPost", "doPut", "doDelete", "doHead", "doOptions")

    /**
     * Handler interfaces whose implementations the framework calls, matched
     * against RESOLVED supertype FQNs, with the methods it calls. Ratpack
     * 2.x and 1.x name the interface in different packages.
     */
    private val HANDLER_SUPERTYPES = mapOf(
        "ratpack.core.handling.Handler" to setOf("handle"),
        "ratpack.handling.Handler" to setOf("handle"),
        "org.springframework.boot.CommandLineRunner" to setOf("run"),
        "org.springframework.boot.ApplicationRunner" to setOf("run"),
        "org.springframework.context.ApplicationListener" to setOf("onApplicationEvent"),
        "org.springframework.beans.factory.InitializingBean" to setOf("afterPropertiesSet"),
        "org.springframework.web.filter.OncePerRequestFilter" to setOf("doFilterInternal"),
        "org.springframework.web.servlet.HandlerInterceptor" to setOf("preHandle", "postHandle", "afterCompletion"),
        "jakarta.servlet.Filter" to setOf("doFilter"),
        "javax.servlet.Filter" to setOf("doFilter"),
        "jakarta.servlet.http.HttpServlet" to SERVLET_METHODS,
        "javax.servlet.http.HttpServlet" to SERVLET_METHODS,
    )

    /** The file-path conventions that mark test sources. */
    private val TEST_PATH_MARKERS = listOf(
        "/src/test/",
        "/src/androidTest/",
        "/src/commonTest/",
        "/src/jvmTest/",
        "/src/iosTest/",
        "\\src\\test\\",
    )

    /**
     * A top-level `main`, or one inside a class: a Java method, or a Kotlin
     * function in an object or companion object that `@JvmStatic` compiles to
     * a static one. Since Java 25 the launcher also starts a method that is
     * neither public nor static, after it has made an instance of the class.
     */
    private fun isMain(node: GraphNodes.GNode): Boolean {
        if (!node.local || node.name != "main") return false
        if (node.ownerless) return true
        val isStatic = "static" in node.function?.modifiers.orEmpty() || "kotlin.jvm.JvmStatic" in node.annotations
        val mayStart = if (node.filePath.endsWith(".java")) node.visibility != "private" && node.function?.body != null else isStatic && node.visibility == "public"
        return mayStart && node.jvmDescriptor?.substringBefore(')') in MAIN_PARAMETERS
    }

    /** The parameters of a `main` in descriptor form. The lowering writes `vararg args: String` without the array. */
    private val MAIN_PARAMETERS = setOf("([Ljava/lang/String;", "(Ljava/lang/String;", "(")

    fun isFrameworkAnnotated(annotations: List<String>): Boolean =
        annotations.any { a -> FRAMEWORK_ANNOTATIONS.any { p -> Classification.suffixMatches(p, a) } }

    /** Only the override is an entry point: the framework never calls the class's other members. */
    fun isHandlerImplementation(node: GraphNodes.GNode): Boolean {
        val function = node.function ?: return false
        if ("override" !in function.modifiers && function.overrides.isEmpty()) return false
        return node.supertypes.any { node.name in HANDLER_SUPERTYPES[it.substringBefore('<')].orEmpty() }
    }

    /** What the creation of an object runs, in a class that a container creates the objects of. */
    fun isContainerCreation(node: GraphNodes.GNode): Boolean {
        val function = node.function ?: return false
        return (node.name == "<init>" || function.initializes != null) && node.ownerAnnotations.any { DiStereotypes.isStereotype(it) }
    }

    /** The class around a companion object that [node] initializes: the first object of that class runs it. */
    private fun classWithCompanion(node: GraphNodes.GNode): String? =
        node.function?.takeIf { "companion" in it.ownerFlags }?.initializes?.substringBeforeLast('.')

    /** A class that extends a component of Android, or that the manifest names as one. */
    fun isAndroidComponent(node: GraphNodes.GNode, manifestClasses: Set<String>): Boolean =
        AndroidComponents.FLAG in node.function?.ownerFlags.orEmpty() || AndroidComponents.isComponent(node.supertypes.asSequence()) ||
            (manifestClasses.isNotEmpty() && node.canonicalName.substringBeforeLast('.', "") in manifestClasses)

    fun isTestSource(filePath: String): Boolean = TEST_PATH_MARKERS.any { filePath.contains(it) }

    /**
     * Selects the root node keys per requested scope. A scope that matches
     * nothing is REPORTED (`callgraph-root-not-found`) — a declared root that
     * found nothing is a fact about the run, never silence.
     */
    fun select(
        requested: List<Pair<RootScope, String?>>,
        nodes: List<GraphNodes.GNode>,
        manifestClasses: Set<String> = emptySet(),
    ): Pair<Map<RootScope, Set<String>>, List<Diagnostic>> {
        val out = linkedMapOf<RootScope, MutableSet<String>>()
        val diagnostics = mutableListOf<Diagnostic>()
        val managed = nodes.filter { node -> node.enclosingClass != null && node.ownerAnnotations.any { DiStereotypes.isStereotype(it) } }
            .mapTo(HashSet()) { it.canonicalName.removeSuffix(".${it.name}") }
        for ((scope, arg) in requested) {
            val matched = sortedSetOf<String>()
            for (node in nodes) {
                val hit = when (scope) {
                    RootScope.MAIN -> isMain(node)
                    RootScope.EXPORTED -> node.local && !node.synthetic &&
                        (node.visibility == "public" || node.visibility == "protected") &&
                        // A public member of a non-public class is not API;
                        // a top-level function has no owner to check.
                        (node.ownerless ||
                            node.ownerVisibility == null ||
                            node.ownerVisibility == "unknown" ||
                            node.ownerVisibility == "public" ||
                            node.ownerVisibility == "protected")

                    RootScope.HANDLERS -> node.local &&
                        (isFrameworkAnnotated(node.annotations) || isFrameworkAnnotated(node.ownerAnnotations) ||
                            isHandlerImplementation(node) || isContainerCreation(node) || classWithCompanion(node) in managed)

                    RootScope.TESTS -> node.local && isTestSource(node.filePath)
                    RootScope.ANDROID -> node.local && isAndroidComponent(node, manifestClasses)
                    // Never matched directly: `all` is the UNION of the
                    // concrete scopes, filled in below. Matching every node
                    // here would root the stdlib and every dependency, making
                    // reachability say "everything runs" — and every
                    // connectivity denominator trivially satisfiable.
                    RootScope.ALL -> false
                    RootScope.SYMBOL -> node.local && arg?.let { regexMatches(it, node.canonicalName) } == true
                }
                if (hit) matched.add(node.key)
            }
            if (scope == RootScope.ALL) {
                for (sub in listOf(RootScope.MAIN, RootScope.EXPORTED, RootScope.HANDLERS, RootScope.TESTS, RootScope.ANDROID)) {
                    matched.addAll(select(listOf(sub to null), nodes, manifestClasses).first[sub].orEmpty())
                }
            }
            if (matched.isEmpty()) {
                diagnostics.add(
                    Diagnostic(
                        code = DiagnosticCodes.CALLGRAPH_ROOT_NOT_FOUND,
                        severity = Severity.WARNING,
                        message = "root scope ${scope.id}${arg?.let { ":$it" } ?: ""} matched no function; " +
                            "the graph's reachability starts nowhere for it",
                        position = Position(".", 1, 1),
                        count = 1,
                    ),
                )
            }
            out.getOrPut(scope) { mutableSetOf() }.addAll(matched)
        }
        return out to diagnostics
    }

    private fun regexMatches(pattern: String, canonical: String): Boolean = try {
        Regex(pattern).containsMatchIn(canonical)
    } catch (_: Exception) {
        false
    }
}
