package demo
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty
internal fun live4() = t()
internal operator fun String.getValue(a: Any?, p: KProperty<*>) = live5()
internal fun live5() = t()
internal operator fun String.invoke(i: Int) = live6()
internal fun live6() = t()
internal operator fun String.iterator() = object : Iterator<Int> { var n = 0; override fun hasNext() = n++ < live7(); override fun next() = live8() }