package demo
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty
internal fun live39() = t()
internal class CmpC(val s: String) : Comparator<String> { override fun compare(a: String, b: String) = live40() }
internal fun live40() = t()
internal class Dele(m: MutableMap<String, Int>) : MutableMap<String, Int> by m { override fun put(key: String, value: Int): Int? = live41() }
internal fun live41() = t()
internal class Str2 { override fun toString() = "" + live42() }