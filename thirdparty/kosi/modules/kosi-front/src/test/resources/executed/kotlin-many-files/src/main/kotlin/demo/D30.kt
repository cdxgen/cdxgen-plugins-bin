package demo
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty
internal fun Meth.other() = live19()
internal fun live18() = t()
internal fun live19() = t()
internal class Cb(val f: (Int) -> Int = { live20() }, val g: (Int) -> Int = ::live21)
internal fun live20() = t()
internal fun live21(i: Int) = t()