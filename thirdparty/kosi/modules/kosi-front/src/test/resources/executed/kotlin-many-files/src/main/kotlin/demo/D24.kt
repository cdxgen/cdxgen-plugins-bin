package demo
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty
internal fun live15() = t()
internal tailrec fun rec(n: Int): Int = if (n == 0) live16() else rec(n - 1)
internal fun live16() = t()
internal class Meth { fun inst(i: Int) = live17(); companion object { val ref = Meth::inst } }
internal fun live17() = t()
internal val fnMap: Map<String, Meth.() -> Int> = mapOf("a" to { live18() }, "b" to Meth::other)