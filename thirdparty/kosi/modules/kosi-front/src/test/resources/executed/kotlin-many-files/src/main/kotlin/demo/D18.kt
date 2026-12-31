package demo
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty
internal fun live11() = t()
internal fun live12() = t()
internal fun live13() = t()
internal inline fun <reified T> typed(f: () -> T): T = f()
internal fun live14() = t()
internal inline fun hi(crossinline f: () -> Unit) { Runnable { f() }.run() }