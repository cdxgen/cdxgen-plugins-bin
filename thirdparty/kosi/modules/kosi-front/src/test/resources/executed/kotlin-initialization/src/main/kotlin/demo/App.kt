package demo

import kotlin.properties.Delegates
import kotlin.properties.ReadOnlyProperty
import kotlin.reflect.KProperty

private object Config { private val suffix by lazy { tail() }; val name = load("name"); private fun load(key: String) = key + suffix; private fun tail() = "!"; init { ready() }; private fun ready() {} }
internal class Holder { companion object { val shared = build(); private fun build() = "shared"; const val FIXED = "fixed"; fun create() = Holder() }; val own = part(); init { check(own) }; private fun part() = "own"; private fun check(s: String) = s.length; constructor() { second() }; private fun second() {} }
internal enum class Color(val code: Int) { RED(codeOf("red")) { override fun mix() = pick() ; private fun pick() = "r" }, BLUE(codeOf("blue")); open fun mix() = plain(); private fun plain() = "p"; companion object { private val byCode = entries.associateBy { it.code }; fun of(code: Int) = byCode[code] ?: fallback(); private fun fallback() = RED } }
private fun codeOf(s: String) = s.length
internal open class Parent { val size = measure(); protected open fun measure() = 0; init { setup() }; private fun setup() {} }
internal class Child(private val n: Int) : Parent() { override fun measure() = compute(); private fun compute() = n + 1 }
internal class Watched { var value: Int by Delegates.observable(start()) { _, _, now -> changed(now) }; private fun start() = 1; private fun changed(n: Int) { seen = n }; var seen = 0; var limited by Delegates.vetoable(0) { _, _, n -> allowed(n) }; private fun allowed(n: Int) = n < 5; val text by Upper("x"); val made by Provider() ; val fromMap by mapOf("fromMap" to 3) }
internal class Upper(private val s: String) : ReadOnlyProperty<Any?, String> { override fun getValue(thisRef: Any?, property: KProperty<*>) = convert(s); private fun convert(t: String) = t.uppercase() }
internal class Provider { operator fun provideDelegate(thisRef: Any?, property: KProperty<*>): Lazy<String> { register(); return lazy { produced() } }; private fun register() {}; private fun produced() = "made" }
internal data class Pair2(val a: Int, val b: String = other()) { val both get() = joined(); private fun joined() = "$a$b" }
private fun other() = "o"
@JvmInline internal value class Id(val raw: String) { init { valid(raw) }; fun short() = cut(raw); private fun cut(s: String) = s.take(1); companion object { private fun valid(s: String) = s.isNotEmpty() } }
internal class Outer(val n: Int) { inner class Inner { fun up() = n + step(); private fun step() = 1; inner class Deep { fun top() = up() + this@Outer.own() } }; private fun own() = 2; class Nested { fun free() = alone(); private fun alone() = 3 } }
internal class Late { lateinit var text: String; fun fill() { text = given() }; private fun given() = "late" }
internal class Chain(val a: Int, val b: Int) { constructor(a: Int) : this(a, derived(a)); constructor() : this(zero()); companion object { private fun derived(n: Int) = n * 2; private fun zero() = 0 } }
internal interface WithObject { companion object { val table = fill(); private fun fill() = listOf(1) } }
internal object Lonely : Runnable { private val text = born(); private fun born() = "born"; override fun run() { println(text) } }

fun main() {
    println(Config.name + Holder.shared + Holder.create().own + Holder.FIXED)
    println(Color.of(3).mix() + Color.of(9).mix() + Color.valueOf("BLUE").mix())
    println(Child(2).size)
    val w = Watched(); w.value = 5; w.limited = 9; println("${w.seen}${w.limited}${w.text}${w.made}${w.fromMap}")
    val (a, b) = Pair2(1); println("$a$b${Pair2(2, "z").copy(a = 3).both}")
    println(Id("abc").short())
    println(Outer(1).Inner().Deep().top() + Outer.Nested().free())
    println(Late().apply { fill() }.text + Chain().b)
    println(WithObject.table)
    Lonely.run()
    println(elsewhere + counted)
}
