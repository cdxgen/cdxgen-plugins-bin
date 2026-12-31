package demo

import java.util.concurrent.atomic.AtomicInteger

internal class Html(private val out: StringBuilder = StringBuilder()) { @DslMarker annotation class Dsl; fun div(id: String = generated(), block: Html.() -> Unit) = apply { out.append(opened(id)); Html(out).block() }; private fun opened(s: String) = "<$s>"; operator fun invoke(s: String) { out.append(texted(s)) }; private fun texted(s: String) = s; override fun toString() = out.toString(); companion object { private val ids = AtomicInteger(); private fun generated() = "id" + ids.incrementAndGet() } }
private inline fun <T> measured(label: String, block: (String) -> T): T { begun(label); try { return block(labelled(label)) } finally { ended() } }
private fun begun(s: String) {}
private fun labelled(s: String) = s
private fun ended() {}
private inline fun <reified T : Any> registered(noinline make: () -> T): Pair<String, () -> T> = named(T::class.java.simpleName) to make
private fun named(s: String) = s
@PublishedApi internal fun published() = "pub"
private fun early(n: Int): String { listOf(1, 2).forEach { if (it == n) return found(it) }; return absent() }
private fun found(n: Int) = "f$n"
private fun absent() = "absent"
private fun memo(): (Int) -> Int { val cache = HashMap<Int, Int>(); fun step(n: Int): Int { return cache.getOrPut(n) { if (n < 2) seed() else step(n - 1) + step(n - 2) } }; val made = ::step; return made }
private fun seed() = 1
private abstract class Machine<S : Machine.State> { interface State { fun enter(m: Machine<*>) {} }; protected abstract val initial: S; private var state: S? = null; fun start() { state = initial; state?.enter(this) } }
private class Door : Machine<Door.At>() { enum class At : State { OPEN { override fun enter(m: Machine<*>) { opening() } }; protected fun opening() { creak() }; private fun creak() {} }; override val initial = At.OPEN }
private object Registry { private val makers = linkedMapOf<String, (Map<String, Any?>) -> Any>(); init { add("a", ::Alpha); add("b") { Beta(it.size) } }; private fun add(k: String, f: (Map<String, Any?>) -> Any) { makers[k] = f }; fun make(k: String) = makers.getValue(k)(mapOf()) }
private class Alpha(args: Map<String, Any?>) { init { alpha() }; private fun alpha() {} }
private class Beta(n: Int) { val x = beta(n); private fun beta(n: Int) = n }
private infix fun <A, B, C> ((A) -> B).then(g: (B) -> C): (A) -> C = { g(this(it)) }
private val pipeline = ::trimmed then ::counted then { finished(it) }
private fun trimmed(s: String) = s.trim()
private fun counted(s: String) = s.length
private fun finished(n: Int) = "$n!"
private class Lazy2<T>(make: () -> T) { val value by lazy(make) }
private val heavy = Lazy2 { heavily() }
private fun heavily() = "heavy"
private class Events { val onChange = mutableListOf<(String) -> Unit>(); operator fun plusAssign(f: (String) -> Unit) { onChange += f }; fun fire(s: String) = onChange.forEach { it(s) } }
private class Screen(events: Events) { init { events += ::changed; events += { s -> typed(s) } }; private fun changed(s: String) {}; private fun typed(s: String) {} }
private open class Shape(val kind: String) { init { register(this) }; open fun draw() = "?"; companion object { val all = mutableListOf<Shape>(); private fun register(s: Shape) { all += s } } }
private object Dot : Shape("dot") { override fun draw() = dotted(); private fun dotted() = "." }
private class Ring : Shape("ring") { override fun draw() = ringed(); private fun ringed() = "o" }
context(s: StringBuilder) private fun contextual() { s.append(inContext()) }
private fun inContext() = "c"
private fun whens(x: Any) = when { x is String && isLong(x) -> long(); x is Int -> { val y = bigger(x); y.toString() }; else -> neither() }
private fun isLong(s: String) = s.length > 3
private fun long() = "long"
private fun bigger(n: Int) = n + 1
private fun neither() = "neither"
private fun tryIt(s: String) = try { parsed(s) } catch (e: NumberFormatException) { recovered() } finally { cleaned() }
private fun parsed(s: String) = s.toInt()
private fun recovered() = -1
private fun cleaned() {}

fun main() {
    println(Html().div { this("a"); div("x") { invoke("b") } }); println(measured("m") { it.length }); println(registered { "x" }.let { it.first + it.second() + published() }); println(early(2) + early(5)); println(memo()(5)); Door().start()
    println(Registry.make("a") != Registry.make("b")); println(pipeline(" ab ")); println(heavy.value); Events().also { Screen(it) }.fire("e"); Ring(); Dot.draw(); println(Shape.all.map { it.draw() }); println(whens("abcd") + whens(1) + whens(1.0)); println(tryIt("x") + tryIt("1"))
}
