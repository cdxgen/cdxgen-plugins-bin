package demo
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty
internal fun live7() = t()
internal fun live8() = t()
internal class G<T : Number>(val x: T) { fun <R> mapp(f: (T) -> R) = f(x) }
internal fun live9(i: Int) = t()
internal class Ini { val a = live10(); val b: Int; init { b = live11() }; constructor() { live12() }; constructor(i: Int) : this() { live13() } }
internal fun live10() = t()