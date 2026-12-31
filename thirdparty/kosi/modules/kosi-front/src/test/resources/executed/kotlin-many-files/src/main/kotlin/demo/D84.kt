package demo
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty
internal fun live50() = t()
internal enum class Cn(val w: Int) { A(1) { override fun q() = live51() }, B(2) { override fun q() = 1 }; abstract fun q(): Int; fun all() = q() }
internal fun live51() = t()
internal class Itx : Iterable<Int> { override fun iterator() = sequence { yield(live52()) }.iterator() }
internal fun live52() = t()