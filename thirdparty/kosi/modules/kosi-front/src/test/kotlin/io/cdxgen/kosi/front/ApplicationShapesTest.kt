package io.cdxgen.kosi.front

import io.cdxgen.kosi.front.LibraryProjects.analyze
import io.cdxgen.kosi.front.LibraryProjects.library
import io.cdxgen.kosi.front.LibraryProjects.libraryEdges
import io.cdxgen.kosi.front.LibraryProjects.project
import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.KosiReport
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Small applications in the shapes that frameworks prescribe: which functions are entry points, and which library a call belongs to. */
class ApplicationShapesTest {

    private fun analyzed(root: Path, vararg roots: String) =
        analyze(root, AnalyzeOptions(backend = Backend.RESOLVED, roots = roots.toList()))

    private fun reached(report: KosiReport): Set<String> {
        val graph = assertNotNull(report.callGraph)
        val names = graph.nodes.filter { it.local }.associate { it.id to it.canonicalName }
        return graph.reachability.filter { it.reached }.mapNotNullTo(sortedSetOf()) { names[it.nodeId] }
    }

    private fun roots(report: KosiReport): List<String> {
        val graph = assertNotNull(report.callGraph)
        val names = graph.nodes.associate { it.id to it.canonicalName }
        return graph.reachability.filter { it.distance == 0 }.map { names.getValue(it.nodeId) }.sorted()
    }

    private fun library(root: Path, coordinates: String, vararg classes: Pair<String, String>) {
        val (group, artifact, version) = coordinates.split(':')
        library(root, group, artifact, version, *classes.map { (name, body) -> name to "package ${name.substringBeforeLast('.')}; public $body" }.toTypedArray())
    }

    // ---- Spring Boot ----------------------------------------------------------------

    private fun spring(vararg files: Pair<String, String>): Path {
        val root = project(
            "build.gradle.kts" to """
                dependencies {
                    implementation("org.springframework:spring-web:6.1.0")
                    implementation("org.springframework:spring-context:6.1.0")
                    implementation("org.springframework.boot:spring-boot:3.2.0")
                    implementation("org.springframework.data:spring-data-commons:3.2.0")
                    implementation("jakarta.annotation:jakarta.annotation-api:2.1.1")
                }
            """,
            *files,
        )
        val web = "org.springframework.web.bind.annotation"
        library(
            root, "org.springframework:spring-web:6.1.0",
            "$web.RestController" to "@interface RestController {}",
            "$web.RequestMapping" to "@interface RequestMapping { String[] value() default {}; }",
            "$web.GetMapping" to "@interface GetMapping { String[] value() default {}; }",
            "$web.PostMapping" to "@interface PostMapping { String[] value() default {}; }",
            "$web.ExceptionHandler" to "@interface ExceptionHandler {}",
            "$web.RequestBody" to "@interface RequestBody {}",
            "$web.RequestParam" to "@interface RequestParam { String value() default \"\"; }",
            "org.springframework.web.client.RestTemplate" to "class RestTemplate { public String getForObject(String url) { return null; } }",
        )
        library(
            root, "org.springframework:spring-context:6.1.0",
            "org.springframework.stereotype.Service" to "@interface Service {}",
            "org.springframework.stereotype.Controller" to "@interface Controller {}",
            "org.springframework.context.annotation.Bean" to "@interface Bean {}",
            "org.springframework.context.annotation.Configuration" to "@interface Configuration {}",
            "org.springframework.scheduling.annotation.Scheduled" to "@interface Scheduled {}",
            "org.springframework.context.event.EventListener" to "@interface EventListener {}",
        )
        library(
            root, "org.springframework.boot:spring-boot:3.2.0",
            "org.springframework.boot.context.properties.ConfigurationProperties" to "@interface ConfigurationProperties { String value() default \"\"; }",
            "org.springframework.boot.SpringApplication" to "class SpringApplication { public static void run(Class<?> c, String[] a) {} }",
            "org.springframework.boot.CommandLineRunner" to "interface CommandLineRunner { void run(String... args) throws Exception; }",
        )
        library(
            root, "org.springframework.data:spring-data-commons:3.2.0",
            "org.springframework.data.repository.CrudRepository" to
                "interface CrudRepository<T, K> { T save(T t); java.util.Optional<T> findById(K k); }",
        )
        library(root, "jakarta.annotation:jakarta.annotation-api:2.1.1", "jakarta.annotation.PostConstruct" to "@interface PostConstruct {}")
        return root
    }

    private val springEdges = listOf(
        "shop.ClientConfig.template -> org.springframework.web.client.RestTemplate [pkg:maven/org.springframework/spring-web@6.1.0]",
        "shop.OrderService.price -> org.springframework.web.client.RestTemplate.getForObject [pkg:maven/org.springframework/spring-web@6.1.0]",
        "shop.OrderService.save -> org.springframework.data.repository.CrudRepository.save [pkg:maven/org.springframework.data/spring-data-commons@3.2.0]",
        "shop.OrderService.unused -> org.springframework.data.repository.CrudRepository.findById [pkg:maven/org.springframework.data/spring-data-commons@3.2.0]",
        "shop.main -> org.springframework.boot.SpringApplication.run [pkg:maven/org.springframework.boot/spring-boot@3.2.0]",
    )

    private val springRoots = listOf(
        "shop.ClientConfig.template", "shop.Failures.failed", "shop.Jobs.clean", "shop.Jobs.started", "shop.Jobs.warmUp",
        "shop.OrderController.create", "shop.OrderController.price", "shop.Pages.home", "shop.Startup.run", "shop.main",
    )

    @Test
    fun aKotlinSpringService() {
        val report = analyzed(
            spring(
                "src/main/kotlin/shop/Shop.kt" to """
                    package shop
                    import jakarta.annotation.PostConstruct
                    import org.springframework.boot.*
                    import org.springframework.boot.context.properties.ConfigurationProperties
                    import org.springframework.context.annotation.*
                    import org.springframework.context.event.EventListener
                    import org.springframework.data.repository.CrudRepository
                    import org.springframework.scheduling.annotation.Scheduled
                    import org.springframework.stereotype.*
                    import org.springframework.web.bind.annotation.*
                    import org.springframework.web.client.RestTemplate

                    class Order(val id: Long, val item: String)
                    interface OrderRepository : CrudRepository<Order, Long>
                    @ConfigurationProperties("shop") class ShopProperties(val url: String)

                    @Configuration class ClientConfig { @Bean fun template() = RestTemplate() }

                    @Service class OrderService(private val orders: OrderRepository, private val http: RestTemplate, private val config: ShopProperties) {
                        fun save(order: Order): Order = orders.save(order)
                        fun price(item: String): String? = http.getForObject(config.url + item)
                        fun unused() = orders.findById(1)
                    }

                    @RestController @RequestMapping("/orders") class OrderController(private val service: OrderService) {
                        @PostMapping fun create(@RequestBody order: Order) = service.save(order)
                        @GetMapping("/price") fun price(@RequestParam("item") item: String) = service.price(item)
                    }

                    @Controller class Pages { @GetMapping("/home") fun home() = "home" }
                    @RestController class Failures { @ExceptionHandler fun failed() = "" }
                    @Service class Jobs { @Scheduled fun clean() {} ; @EventListener fun started() {}; @PostConstruct fun warmUp() {}; fun never() {} }
                    @Service class Startup : CommandLineRunner { override fun run(vararg args: String) {} }
                    fun main(args: Array<String>) = SpringApplication.run(Order::class.java, args)
                """,
            ),
            "main", "handlers",
        )
        assertEquals(springRoots, roots(report).filter { "<init>" !in it })
        // Spring makes the objects, and these constructors store their parameters.
        assertEquals(listOf("shop.OrderController.<init>", "shop.OrderService.<init>"), roots(report).filter { "<init>" in it })
        assertEquals(springEdges, libraryEdges(report))
        assertEquals(listOf("GET /home", "GET /orders/price", "POST /orders"), report.apiEndpoints.filter { it.httpMethods.isNotEmpty() }.map { "${it.httpMethods.joinToString()} ${it.pathTemplate}" }.sorted())
        assertTrue(reached(report).none { it in setOf("shop.OrderService.unused", "shop.Jobs.never") })
    }

    @Test
    fun aJavaSpringService() {
        val imports = """
            package shop;
            import jakarta.annotation.PostConstruct;
            import org.springframework.boot.*;
            import org.springframework.context.annotation.*;
            import org.springframework.context.event.EventListener;
            import org.springframework.data.repository.CrudRepository;
            import org.springframework.scheduling.annotation.Scheduled;
            import org.springframework.stereotype.*;
            import org.springframework.web.bind.annotation.*;
            import org.springframework.web.client.RestTemplate;
        """.trimIndent()
        fun java(name: String, source: String) = "src/main/java/shop/$name.java" to "$imports\n$source"
        val report = analyzed(
            spring(
                java("Order", "public record Order(long id, String item) {}"),
                java("OrderRepository", "public interface OrderRepository extends CrudRepository<Order, Long> {}"),
                java("ClientConfig", "@Configuration public class ClientConfig { @Bean public RestTemplate template() { return new RestTemplate(); } }"),
                java(
                    "OrderService",
                    """
                    @Service public class OrderService {
                      private final OrderRepository orders; private final RestTemplate http;
                      public OrderService(OrderRepository orders, RestTemplate http) { this.orders = orders; this.http = http; }
                      public Order save(Order order) { return orders.save(order); }
                      public String price(String item) { return http.getForObject("http://prices/" + item); }
                      public Object unused() { return orders.findById(1L); }
                    }
                    """.trimIndent(),
                ),
                java(
                    "OrderController",
                    """
                    @RestController @RequestMapping("/orders") public class OrderController {
                      private final OrderService service;
                      public OrderController(OrderService service) { this.service = service; }
                      @PostMapping public Order create(@RequestBody Order order) { return service.save(order); }
                      @GetMapping("/price") public String price(@RequestParam("item") String item) { return service.price(item); }
                    }
                    """.trimIndent(),
                ),
                java("Pages", "@Controller class Pages { @GetMapping(\"/home\") String home() { return \"home\"; } }"),
                java("Failures", "@RestController class Failures { @ExceptionHandler String failed() { return \"\"; } }"),
                java("Jobs", "@Service class Jobs { @Scheduled void clean() {} @EventListener void started() {} @PostConstruct void warmUp() {} void never() {} }"),
                java("Startup", "@Service class Startup implements CommandLineRunner { public void run(String... args) {} }"),
                java("ShopApplication", "public class ShopApplication { public static void main(String[] args) { SpringApplication.run(ShopApplication.class, args); } }"),
            ),
            "main", "handlers",
        )
        assertEquals(springRoots, roots(report).filterNot { "<init>" in it }.map { it.replace("ShopApplication.", "") }.sorted())
        assertEquals(springEdges, libraryEdges(report).map { it.replace("ShopApplication.", "") }.sorted())
        assertEquals(listOf("GET /home", "GET /orders/price", "POST /orders"), report.apiEndpoints.filter { it.httpMethods.isNotEmpty() }.map { "${it.httpMethods.joinToString()} ${it.pathTemplate}" }.sorted())
        val controller = report.declarations.single { it.canonicalName == "shop.OrderController" }
        assertEquals(listOf("RequestMapping", "RestController"), controller.annotations.map { it.name }.sorted())
        // A public method of a Java bean that nothing calls is told apart from one that a framework may call.
        val graph = assertNotNull(report.callGraph)
        val unused = graph.nodes.single { it.canonicalName == "shop.OrderService.unused" }
        assertTrue(report.usages.any { it.name == "orders.findById" && it.enclosingFunctionId == unused.id })
        assertTrue(report.usages.filter { it.name == "orders.save" }.all { it.enclosingFunctionId != null })
    }

    // ---- Android --------------------------------------------------------------------

    private fun android(vararg files: Pair<String, String>): Path {
        val root = project(
            "build.gradle.kts" to """
                dependencies {
                    implementation("androidx.appcompat:appcompat:1.6.1")
                    implementation("androidx.fragment:fragment:1.6.2")
                    implementation("com.google.android:android:4.1.1.4")
                    implementation("com.squareup.okhttp3:okhttp:4.12.0")
                }
            """,
            "src/main/AndroidManifest.xml" to """
                <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app">
                  <application android:name=".App">
                    <activity android:name=".MainActivity" android:exported="true">
                      <intent-filter><action android:name="android.intent.action.MAIN"/></intent-filter>
                    </activity>
                    <service android:name="app.SyncService"/>
                    <receiver android:name=".BootReceiver" android:exported="true"/>
                  </application>
                </manifest>
            """,
            *files,
        )
        library(
            root, "com.google.android:android:4.1.1.4",
            "android.os.Bundle" to "class Bundle {}",
            "android.content.Context" to "class Context {}",
            "android.content.Intent" to "class Intent { public String getStringExtra(String n) { return null; } }",
            "android.content.BroadcastReceiver" to "abstract class BroadcastReceiver { public abstract void onReceive(Context c, Intent i); }",
            "android.view.LayoutInflater" to "class LayoutInflater {}",
            "android.view.View" to "class View { public interface OnClickListener { void onClick(View v); } public void setOnClickListener(OnClickListener l) {} }",
            "android.widget.TextView" to "class TextView extends android.view.View { public CharSequence getText() { return null; } public void setText(CharSequence t) {} }",
            "android.app.Application" to "class Application extends android.content.Context { public void onCreate() {} }",
            "android.app.Service" to "abstract class Service extends android.content.Context { public int onStartCommand(android.content.Intent i, int f, int s) { return 0; } }",
            "android.app.Activity" to "class Activity extends android.content.Context { protected void onCreate(android.os.Bundle b) {} " +
                "public void setContentView(android.view.View v) {} public android.view.LayoutInflater getLayoutInflater() { return null; } }",
        )
        library(
            root, "androidx.fragment:fragment:1.6.2",
            "androidx.fragment.app.Fragment" to "class Fragment { public void onCreate(android.os.Bundle b) {} public void onDestroyView() {} }",
            "androidx.fragment.app.FragmentActivity" to "class FragmentActivity extends android.app.Activity {}",
        )
        library(
            root, "androidx.appcompat:appcompat:1.6.1",
            "androidx.appcompat.app.AppCompatActivity" to "class AppCompatActivity extends androidx.fragment.app.FragmentActivity {}",
        )
        library(
            root, "com.squareup.okhttp3:okhttp:4.12.0",
            "okhttp3.OkHttpClient" to "class OkHttpClient { public void newCall(String url) {} }",
        )
        return root
    }

    @Test
    fun anAndroidApplication() {
        val report = analyzed(
            android(
                "src/main/kotlin/app/Main.kt" to """
                    package app
                    import android.content.*
                    import android.os.Bundle
                    import androidx.appcompat.app.AppCompatActivity
                    import androidx.fragment.app.Fragment
                    import app.databinding.ActivityMainBinding
                    import okhttp3.OkHttpClient

                    // The build generates `ActivityMainBinding`, so it is not known here.
                    class App : android.app.Application() { override fun onCreate() { super.onCreate(); Api.start() } }

                    abstract class BaseActivity : AppCompatActivity()

                    class MainActivity : BaseActivity() {
                        private lateinit var binding: ActivityMainBinding
                        private val api by lazy { Api }
                        override fun onCreate(state: Bundle?) {
                            super.onCreate(state)
                            binding = ActivityMainBinding.inflate(layoutInflater)
                            setContentView(binding.root)
                            binding.title.text = "Hello"
                            binding.send.setOnClickListener { api.send(binding.title.text.toString()) }
                        }
                        fun helper() = Unit
                    }

                    class Details : Fragment() { override fun onDestroyView() { Api.stop() } }
                    class SyncService : android.app.Service() { override fun onStartCommand(i: Intent?, f: Int, s: Int): Int { Api.start(); return 0 } }
                    class BootReceiver : BroadcastReceiver() { override fun onReceive(c: Context, i: Intent) { Api.send(i.getStringExtra("url")!!) } }

                    object Api {
                        private val client = OkHttpClient()
                        fun start() {}
                        fun stop() {}
                        fun send(url: String) = client.newCall(url)
                        fun never() {}
                    }
                """,
            ),
            "android",
        )
        val found = roots(report).filterNot { it.endsWith(">") || "\$lambda" in it }
        assertEquals(
            listOf("app.App.onCreate", "app.BootReceiver.onReceive", "app.Details.onDestroyView", "app.MainActivity.onCreate", "app.SyncService.onStartCommand"),
            found.filter { it.substringAfterLast('.').startsWith("on") },
        )
        val live = reached(report)
        assertTrue(live.containsAll(listOf("app.Api.send", "app.Api.start", "app.Api.stop")), live.toString())
        assertTrue("app.Api.never" !in live)
        val edges = libraryEdges(report)
        // `super.onCreate()` runs the function of the library, not the override.
        assertEquals(listOf("app.App.onCreate -> android.app.Application.onCreate"), edges.filter { "App.onCreate" in it }.map { it.substringBefore(" [") })
        assertTrue(assertNotNull(report.callGraph).edges.none { it.sourceId == it.targetId })
        assertTrue("app.Api.send -> okhttp3.OkHttpClient.newCall [pkg:maven/com.squareup.okhttp3/okhttp@4.12.0]" in edges, edges.joinToString("\n"))
        assertEquals(
            listOf(
                "app.MainActivity.onCreate -> android.app.Activity.getLayoutInflater", "app.MainActivity.onCreate -> android.app.Activity.onCreate",
                "app.MainActivity.onCreate -> android.app.Activity.setContentView",
            ),
            edges.filter { it.startsWith("app.MainActivity.onCreate ") }.map { it.substringBefore(" [") },
        )
    }

    // ---- Multiplatform --------------------------------------------------------------

    @Test
    fun aMultiplatformLibrary() {
        val root = project(
            "build.gradle.kts" to """
                plugins { kotlin("multiplatform") version "2.0.0" }
                kotlin {
                    jvm()
                    androidTarget()
                    sourceSets {
                        commonMain.dependencies { implementation("sample:common:1.0") }
                        jvmMain.dependencies { implementation("sample:desktop:1.0") }
                        androidMain.dependencies { implementation("sample:mobile:1.0") }
                    }
                }
            """,
            "src/commonMain/kotlin/kit/Kit.kt" to """
                package kit
                import common.Log
                expect class Store() { fun read(key: String): String; val size: Int }
                expect fun platform(): String
                class Screen(private val store: Store) {
                    fun show(): String { Log.write(platform()); return store.read("a") + store.size }
                }
            """,
            "src/jvmMain/kotlin/kit/Kit.jvm.kt" to """
                package kit
                import desktop.Files
                actual class Store actual constructor() {
                    actual fun read(key: String): String = Files.read(key)
                    actual val size: Int get() = Files.count()
                }
                actual fun platform(): String = "jvm" + Files.count()
                fun main() { println(Screen(Store()).show()) }
            """,
            "src/androidMain/kotlin/kit/Kit.android.kt" to """
                package kit
                import mobile.Prefs
                actual class Store actual constructor() {
                    actual fun read(key: String): String = Prefs.get(key)
                    actual val size: Int get() = 0
                }
                actual fun platform(): String = "android" + Prefs.get("version")
            """,
        )
        library(root, "sample:common:1.0", "common.Log" to "class Log { public static void write(String s) {} }")
        library(root, "sample:desktop:1.0", "desktop.Files" to "class Files { public static String read(String s) { return null; } public static int count() { return 0; } }")
        library(root, "sample:mobile:1.0", "mobile.Prefs" to "class Prefs { public static String get(String s) { return null; } }")
        val report = analyzed(root, "main")
        assertEquals(
            listOf(
                "kit.Screen.show -> common.Log.write [pkg:maven/sample/common@1.0]",
                "kit.Store.getSize -> desktop.Files.count [pkg:maven/sample/desktop@1.0]",
                "kit.Store.read -> desktop.Files.read [pkg:maven/sample/desktop@1.0]",
                "kit.Store.read -> mobile.Prefs.get [pkg:maven/sample/mobile@1.0]",
                "kit.platform -> desktop.Files.count [pkg:maven/sample/desktop@1.0]",
                "kit.platform -> mobile.Prefs.get [pkg:maven/sample/mobile@1.0]",
            ),
            libraryEdges(report),
        )
        assertEquals(
            listOf("kit.Screen.show", "kit.Store.getSize", "kit.Store.read", "kit.main", "kit.platform"),
            reached(report).filterNot { "<" in it },
        )
    }

    /** An argument whose type is not on the class path hides the overload, and not the function when it is certain. */
    @Test
    fun aCallWithAnUnknownArgument() {
        val root = project(
            "build.gradle.kts" to """dependencies { implementation("sample:tool:1.0") }""",
            "src/main/kotlin/App.kt" to """
                import gone.Options
                import tool.Tool
                fun main() { Tool().start(Options()); println("x") }
            """,
        )
        library(root, "sample:tool:1.0", "tool.Tool" to "class Tool { public void start(String s) {} }")
        assertEquals(
            listOf("main -> tool.Tool [pkg:maven/sample/tool@1.0]", "main -> tool.Tool.start [pkg:maven/sample/tool@1.0]"),
            libraryEdges(analyzed(root, "main")),
        )
    }
}
