package demo
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty
internal interface W1 { fun a() = live1(); companion object { fun mk() = live2() }; private fun p() = 1 }
internal fun live1() = t()
internal fun live2() = t()
internal class W1I : W1
internal class Dl : ReadWriteProperty<Any?, Int> { override fun getValue(thisRef: Any?, property: KProperty<*>) = live3(); override fun setValue(thisRef: Any?, property: KProperty<*>, value: Int) { live4() } }
internal fun live3() = t()