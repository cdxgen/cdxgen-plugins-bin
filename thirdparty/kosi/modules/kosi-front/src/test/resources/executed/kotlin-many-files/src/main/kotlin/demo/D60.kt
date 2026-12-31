package demo
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty
internal class AbI : Ab() { override val v get() = live37() }
internal fun live37() = t()
internal class AbC(override val v: Int = live38()) : Ab()
internal fun live38() = t()
internal open class Pro { protected open val nm: String = "a"; fun show() = this.nm }
internal class ProI : Pro() { override val nm: String get() = "" + live39() }