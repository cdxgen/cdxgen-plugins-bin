package demo
import kotlin.reflect.KProperty0
import kotlin.reflect.full.*
interface Plug { fun go(): Int }
internal class PlugX : Plug { override fun go() = liveSealed() ; private fun liveSealed() = t() }
internal class Rec1(val a: Int) { constructor() : this(live2nd()) }
private fun live2nd() = t()
internal sealed class Se { abstract fun go(): Int; class A : Se() { override fun go() = liveSe() } }
private fun liveSe() = t()
private fun helper(name: String, o: Any) = o.javaClass.getMethod(name).invoke(o)
fun main() { 
  Rec1::class.constructors.first { it.parameters.isEmpty() }.call()
  Se::class.sealedSubclasses.forEach { it.createInstance().go() }
}
