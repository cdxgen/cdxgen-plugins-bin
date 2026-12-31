package demo
import kotlin.reflect.full.*
import kotlin.reflect.jvm.isAccessible
private class Bean { private val hidden get() = livePrivGetter(); val n = 1 }
private fun livePrivGetter() = t()
fun main() {
  val b: Any = Bean()
  b::class.declaredMemberProperties.forEach { it.isAccessible = true; it.getter.call(b) }
}
