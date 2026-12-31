package demo
import kotlin.reflect.full.*
import kotlin.reflect.jvm.isAccessible
private class Holder { class Plug { init { liveNested() } }; class Plug2 { init { liveNested2() } } }
private fun liveNested() = t()
private fun liveNested2() = t()
fun main() { val h: Any = Holder(); h::class.nestedClasses.forEach { it.createInstance() }; for (c in h.javaClass.declaredClasses) c.getDeclaredConstructor().newInstance() }
