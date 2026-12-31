package demo

import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KMutableProperty0
import kotlin.reflect.KProperty

internal interface Printer { val name: String; fun print(s: String): String; fun twice(s: String) = print(s) + print(s) }
internal class Plain : Printer { override val name get() = named(); private fun named() = "plain"; override fun print(s: String) = shown(s); private fun shown(s: String) = s }
internal class Fancy(p: Printer) : Printer by p { override fun print(s: String) = "*" + star(s); private fun star(s: String) = s }
internal class Lazily(make: () -> Printer) : Printer by make() 
internal object Shared : Printer by Plain()
internal class Stored<T>(private var value: T) : ReadWriteProperty<Any?, T> { override fun getValue(thisRef: Any?, property: KProperty<*>): T = read(); private fun read() = value; override fun setValue(thisRef: Any?, property: KProperty<*>, value: T) { write(value) }; private fun write(v: T) { value = v } }
internal class Form { var text by Stored(first()); private fun first() = "a"; private var raw = 1; get() = field + seen(); private fun seen() = 0; var alias by ::raw; var other by this::text; val once by lazy(LazyThreadSafetyMode.NONE) { computed() }; private fun computed() = 3 }
internal class Slot(val n: Int)
internal operator fun Slot.getValue(thisRef: Any?, property: KProperty<*>) = fromSlot(n)
private fun fromSlot(n: Int) = n * 2
internal class Named(val prefix: String)
internal operator fun Named.provideDelegate(thisRef: Any?, property: KProperty<*>) = Slot(size(prefix + property.name))
private fun size(s: String) = s.length
internal val Form.extended by Slot(4)
internal class Own : Lazy<String> { override val value get() = owned(); private fun owned() = "own"; override fun isInitialized() = true }
internal val top by Own()
private fun set(p: KMutableProperty0<String>, v: String) { p.set(v) }
internal class Tracked { var x = ""; set(value) { field = tracked(value) }; private fun tracked(s: String) = "$s!" }
internal class Fun : (Int) -> Int { override fun invoke(p1: Int) = called(p1); private fun called(n: Int) = n + 1 }
internal class Task : suspend () -> Unit { override suspend fun invoke() { ran() }; private fun ran() { println("task") } }
internal class Ticks : Iterable<Int> by listOf(tick(), tick())
private fun tick() = 1

fun main() {
    println(Fancy(Plain()).twice("a") + Lazily { made() }.name + Shared.twice("b") + Shared.name)
    val form = Form(); form.text = "b"; form.alias = 5; form.other = "c"; println("${form.text}${form.alias}${form.other}${form.once}${form.extended}$top")
    val local by Named("n"); println(local); var changed by Stored(1); changed += 1; println(changed)
    val tracked = Tracked(); set(tracked::x, "v"); println(tracked.x)
    println(listOf(1).map(Fun())); println(Ticks().sum()); kotlinx.coroutines.runBlocking { Task()() }
}
private fun made(): Printer = Plain()
