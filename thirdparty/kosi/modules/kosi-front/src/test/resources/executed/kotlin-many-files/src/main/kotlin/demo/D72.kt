package demo
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty
internal fun live42() = t()
internal fun nullRef(f: (() -> Int)?) = f?.invoke()
internal fun live43() = t()
internal fun live44() = t()
internal class SetP { var cb: (() -> Int)? = null; fun fire() = cb?.invoke() }
@JvmInline internal value class Vc(val i: Int) { init { live45() }; val d get() = live46() }