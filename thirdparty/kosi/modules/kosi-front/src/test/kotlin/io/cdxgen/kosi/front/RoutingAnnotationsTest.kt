package io.cdxgen.kosi.front

import io.cdxgen.kosi.front.LibraryProjects.analyze
import io.cdxgen.kosi.front.LibraryProjects.library
import io.cdxgen.kosi.front.LibraryProjects.project
import io.cdxgen.kosi.schema.KosiReport
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Which annotations an endpoint names as the ones that route requests to it. */
class RoutingAnnotationsTest {

    private val web = "org.springframework.web.bind.annotation"
    private val build = "build.gradle.kts" to
        """dependencies { implementation("sample:web:1.0"); implementation("sample:rest:1.0"); implementation("com.google.api.grpc:grpc-stub:1.0") }"""

    private fun report(vararg files: Pair<String, String>, jars: Boolean = true): KosiReport {
        val root = project(build, *files)
        if (jars) {
            val head = "import java.lang.annotation.*; @Retention(RetentionPolicy.RUNTIME) "
            library(
                root, "sample", "web", "1.0",
                "$web.RequestMethod" to "package $web; public enum RequestMethod { GET, POST }",
                "$web.RequestMapping" to "package $web; $head public @interface RequestMapping { String[] value() default {}; RequestMethod[] method() default {}; }",
                "$web.GetMapping" to "package $web; $head public @interface GetMapping { String[] value() default {}; }",
                "$web.RestController" to "package $web; $head public @interface RestController {}",
                "org.springframework.stereotype.Controller" to "package org.springframework.stereotype; $head public @interface Controller {}",
                "jakarta.servlet.http.HttpServlet" to "package jakarta.servlet.http; public class HttpServlet { protected void doGet(String a) {} }",
                "jakarta.servlet.annotation.WebServlet" to "package jakarta.servlet.annotation; $head public @interface WebServlet { String[] value() default {}; }",
            )
            library(
                root, "sample", "rest", "1.0",
                "jakarta.ws.rs.Path" to "package jakarta.ws.rs; $head public @interface Path { String value(); }",
                "jakarta.ws.rs.GET" to "package jakarta.ws.rs; $head @HttpMethod(\"GET\") public @interface GET {}",
                "jakarta.ws.rs.HttpMethod" to "package jakarta.ws.rs; $head public @interface HttpMethod { String value(); }",
                "io.grpc.BindableService" to "package io.grpc; public interface BindableService {}",
            )
        }
        return analyze(root)
    }

    private fun kotlin(source: String) = "src/main/kotlin/App.kt" to
        "package demo\nimport $web.*\nimport org.springframework.stereotype.Controller\nimport jakarta.ws.rs.*\n" + source.trimIndent()

    /** `path handler: line:column name library ...` of every endpoint. */
    private fun routes(report: KosiReport): List<String> = report.apiEndpoints.map { endpoint ->
        "${endpoint.pathTemplate} ${endpoint.handlerSymbol.substringAfter("demo.")}:" + endpoint.routedBy.sortedBy { it.position.line * 1000 + it.position.column }
            .joinToString("") { " ${it.position.line}:${it.position.column} ${it.name.substringAfterLast('.')} ${it.libraryPurl?.substringAfterLast('/')?.substringBefore('@') ?: "-"}" }
    }.sorted()

    @Test
    fun aMappingAndTheOneOfItsClassRouteAndAMarkerDoesNot() {
        val report = report(
            kotlin(
                """
                @Controller @RequestMapping("/a") class Api {
                    @GetMapping("/x") fun x() = ""
                    @Deprecated("") fun none() = ""
                }
                @RestController class Plain { @GetMapping("/y") fun y() = "" }
                class Unmarked { @GetMapping("/z") fun z() = "" }
                """,
            ),
        )
        assertEquals(listOf("/a/x Api.x: 5:13 RequestMapping web 6:5 GetMapping web", "/y Plain.y: 9:31 GetMapping web"), routes(report))
        // A usage of the annotation is at each of these places.
        val usages = report.usages.filter { it.usageKind == "annotation" }.mapTo(HashSet()) { it.position to it.libraryPurl }
        assertTrue(report.apiEndpoints.flatMap { it.routedBy }.all { (it.position to it.libraryPurl) in usages })
    }

    @Test
    fun anAnnotationOfTheProjectRoutesWithTheOneItCarries() = assertEquals(
        listOf(
            "/m Api.many: 9:5 RequestMapping web", "/o Api.once: 8:5 RequestMapping web",
            "/v Shape.verb: 13:1 Path rest 13:27 HttpMethod rest",
        ),
        routes(
            report(
                kotlin(
                    """
                    @RequestMapping(method = [RequestMethod.POST]) annotation class PostJson(vararg val value: String)
                    @PostJson annotation class Audited(vararg val value: String)
                    @RestController class Api {
                        @PostJson("/o") fun once() = ""
                        @Audited("/m") fun many() = ""
                        @Loop fun loop() = ""
                    }
                    @HttpMethod("REPORT") annotation class REPORT
                    @Path("/v") class Shape { @REPORT fun verb() = "" }
                    @Loop annotation class Loop
                    """,
                ),
            ),
        ),
    )

    @Test
    fun anInheritedMappingIsAtTheOverriddenMember() = assertEquals(
        listOf("/b/i Impl.item: 6:1 RequestMapping web 7:21 GetMapping web", "/b/j Impl.job: 6:1 RequestMapping web 8:5 RequestMapping web"),
        routes(
            report(
                kotlin(
                    """
                    @RequestMapping annotation class Own(vararg val value: String)
                    @RequestMapping("/b") interface Items {
                        @Deprecated("") @GetMapping("/i") fun item(): String
                        @Own("/j") fun job(): String
                    }
                    @RestController class Impl : Items {
                        override fun item() = ""
                        override fun job() = ""
                    }
                    """,
                ),
            ),
        ),
    )

    @Test
    fun aJavaClassRoutesTheSameWay() = assertEquals(
        listOf("/j J.get: 4:17 GetMapping web", "/s S.doGet: 6:1 WebServlet web"),
        routes(
            report(
                "src/main/java/demo/J.java" to """
                    package demo;
                    import $web.*;
                    @RestController public class J {
                        @Deprecated @GetMapping("/j") public String get() { return ""; }
                    }
                    @jakarta.servlet.annotation.WebServlet("/s") class S extends jakarta.servlet.http.HttpServlet { protected void doGet(String a) {} }
                """,
            ),
        ),
    )

    @Test
    fun theLibraryIsMissingWithoutItsJarAndTheListWithoutAnAnnotation() {
        val source = """
            package demo
            import $web.GetMapping
            import $web.RestController
            @RestController class Api { @GetMapping("/x") fun x() = "" }
        """
        assertEquals(listOf("/x Api.x: 4:29 GetMapping -"), routes(report("src/main/kotlin/App.kt" to source, jars = false)))
        val manifest = report(
            "src/main/kotlin/App.kt" to "package demo\nclass S { fun doGet(a: String) = a }",
            "src/main/webapp/WEB-INF/web.xml" to """
                <web-app><servlet><servlet-name>s</servlet-name><servlet-class>demo.S</servlet-class></servlet>
                <servlet-mapping><servlet-name>s</servlet-name><url-pattern>/s</url-pattern></servlet-mapping></web-app>
            """,
        )
        assertEquals(listOf("/s S.doGet:"), routes(manifest))
        assertTrue("routedBy" !in manifest.toJson(pretty = false))
    }

    @Test
    fun anAnnotationOfTheProjectWithTheNameOfSpringsRoutesNothing() {
        val own = "package own\nannotation class GetMapping(val value: String)\nannotation class RestController\nannotation class Path(val value: String)\n" +
            "@RestController class Own { @GetMapping(\"/own\") fun own() = 1 }\n@Path(\"/p\") class Other { @GetMapping(\"/own\") fun own() = 1 }\n"
        assertEquals(emptyList(), routes(report("src/main/kotlin/Own.kt" to own)))
        // The same with a file next to it that uses the annotations of Spring.
        val spring = kotlin("@RestController class Api { @GetMapping(\"/x\") fun x() = 1 }")
        for (jars in listOf(true, false)) assertEquals(listOf("/x"), report("src/main/kotlin/Own.kt" to own, spring, jars = jars).apiEndpoints.map { it.pathTemplate }, "$jars")
    }

    @Test
    fun aComposedAnnotationGivesItsPathAndItsArguments() {
        val composed = """
            @Retention(AnnotationRetention.RUNTIME) annotation class AliasFor(val value: String = "", val annotation: kotlin.reflect.KClass<*> = Any::class, val attribute: String = "")
        """.trimIndent()
        val report = report(
            "src/main/kotlin/Alias.kt" to "package org.springframework.core.annotation\n$composed\n",
            "src/main/kotlin/App.kt" to """
                package demo
                import $web.*
                import org.springframework.core.annotation.AliasFor
                @RequestMapping("/v1") annotation class First
                @First @RestController annotation class Second(val value: String = "")
                @GetMapping annotation class Fetch(@get:AliasFor(annotation = GetMapping::class, attribute = "value") val route: String)
                @First @RestController class A { @GetMapping("/a") fun a() = 1 }
                @Second class B { @GetMapping("/b") fun b() = 1; @Fetch("/c") fun c() = 1; @Fetch(route = "/d") fun d() = 1 }
            """.trimIndent(),
        )
        assertEquals(listOf("/v1/a", "/v1/b", "/v1/c", "/v1/d"), report.apiEndpoints.map { it.pathTemplate }.sorted())
    }

    @Test
    fun aComposedAnnotationOfALibraryIsFollowed() {
        val root = project(
            "build.gradle.kts" to """dependencies { implementation("sample:web:1.0"); implementation("sample:company:1.0") }""",
            "src/main/kotlin/App.kt" to "package demo\nimport company.*\nimport $web.GetMapping\n@Api class A { @GetMapping(\"/a\") fun a() = 1; @Status fun b() = 1 }\n",
            "src/main/java/demo/J.java" to "package demo;\nimport company.*;\nimport $web.GetMapping;\n@Api public class J { @GetMapping(\"/j\") public String j() { return null; } }\n",
        )
        val head = "import java.lang.annotation.*; @Retention(RetentionPolicy.RUNTIME) "
        library(
            root, "sample", "web", "1.0",
            "$web.RequestMapping" to "package $web; $head public @interface RequestMapping { String[] value() default {}; }",
            "$web.GetMapping" to "package $web; $head public @interface GetMapping { String[] value() default {}; }",
            "$web.RestController" to "package $web; $head public @interface RestController {}",
        )
        library(
            root, "sample", "company", "1.0",
            "company.Api" to "package company; $head @$web.RestController @$web.RequestMapping(\"/company\") public @interface Api {}",
            "company.Status" to "package company; $head @$web.GetMapping(\"/status\") public @interface Status {}",
        )
        assertEquals(listOf("/company/a", "/company/j", "/company/status"), analyze(root).apiEndpoints.map { it.pathTemplate }.sorted())
    }
}
