package demo

internal class Money(val n: Int) : Comparable<Money> { override fun compareTo(other: Money) = by(other); private fun by(o: Money) = n - o.n; override fun toString() = text(); private fun text() = "m$n"; override fun equals(other: Any?) = other is Money && eq(other); private fun eq(o: Money) = n == o.n; override fun hashCode() = hash(); private fun hash() = n }
internal data class Purse(val money: Money, val note: Note)
internal class Note { override fun toString() = noted(); private fun noted() = "note"; override fun hashCode() = notedHash(); private fun notedHash() = 1; override fun equals(other: Any?) = notedSame(); private fun notedSame() = true }
internal class Zone(val from: Int) { operator fun contains(n: Int) = inside(n); private fun inside(n: Int) = n > from; operator fun iterator() = items().iterator(); private fun items() = listOf(from) }
internal class Entry(val a: Int, val b: Int) { operator fun component1() = one(); private fun one() = a; operator fun component2() = two(); private fun two() = b }
internal class Text(val s: String) { operator fun plus(o: Any) = Text(s + joined(o)); private fun joined(o: Any) = o.toString(); override fun toString() = s }
internal class Table { private val cells = mutableMapOf<String, Int>(); operator fun get(k: String) = cells[k] ?: missing(); private fun missing() = 0; operator fun set(k: String, v: Int) { cells[k] = stored(v) }; private fun stored(v: Int) = v }
internal class Rare { override fun toString() = rare(); private fun rare() = "rare" }
internal class Fallback : Exception() { override val message get() = said(); private fun said() = "said" }
internal class Guard : java.io.Closeable { override fun close() { guarded() }; private fun guarded() {} }
internal sealed interface Shape { data object Dot : Shape { override fun toString() = dot(); private fun dot() = "." }; data class Line(val n: Int) : Shape }
internal class Wrapped<T : Comparable<T>>(val items: List<T>) { fun top() = items.maxOrNull() }
internal abstract class Late { init { println(described()) }; private fun described() = "is " + this; override fun toString() = kind(); abstract fun kind(): String }
internal class Later : Late() { override fun kind() = later(); private fun later() = "later" }

fun main() {
    println(Purse(Money(1), Note())); println(setOf(Purse(Money(1), Note()), Purse(Money(1), Note())).size)
    println(Wrapped(listOf(Money(1), Money(2))).top()); println(maxOf(Money(3), Money(4)).coerceIn(Money(1), Money(2))); println(Money(2) in Money(1)..Money(3))
    println(when (5) { in Zone(3) -> yes(); else -> no() }); for (n in Zone(1)) println(n)
    listOf(Entry(1, 2)).forEach { (a, b) -> println(a + b) }; for ((i, e) in listOf(Entry(3, 4)).withIndex()) { val (a) = e; println(a + i) }
    var t = Text("a"); t += Rare(); println(t); val table = Table(); table["x"] += 2; table["x"]++; println(table["x"])
    println("${Rare()}" + Rare()); println(buildString { append(Rare()) }); println(listOf<Any>(Rare()).joinToString())
    try { throw Fallback() } catch (e: Fallback) { println(e.message) } finally { finished() }
    Guard().use { }; listOf(Shape.Dot, Shape.Line(1)).forEach { println(it) }; Later()
    val absent: String? = null; println(absent ?: fallback()); println(absent?.length.orZero()); requireNotNull(present()) { unused() }
    val action: (() -> String)? = ::optional; println(action?.invoke()); println((if (action != null) ::picked else ::unpicked)())
    println(listOf(3, 1).sortedWith(compareBy { key(it) })); println(sequenceOf(1, 2).map(::lazily).first()); outer@ for (i in 0..1) { if (skips(i)) continue@outer; println(i) }
    do { val again = repeats() } while (again); println(Array(2) { filled(it) }.size); println(IntArray(1) { filled(it) }[0])
}
private fun yes() = "yes"
private fun no() = "no"
private fun finished() {}
private fun fallback() = "fallback"
private fun Int?.orZero() = this ?: zero()
private fun zero() = 0
private fun present(): String? = "p"
private fun unused() = "u"
private fun optional() = "optional"
private fun picked() = "picked"
private fun unpicked() = "unpicked"
private fun key(n: Int) = n
private fun lazily(n: Int) = n
private fun skips(n: Int) = n == 0
private fun repeats() = false
private fun filled(n: Int) = n
