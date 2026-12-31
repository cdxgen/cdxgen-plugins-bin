package demo.u6
interface ApiU6 { fun get(n: Int = defU6()): Int }
fun defU6() = 1
class ImplU6 : ApiU6 { override fun get(n: Int) = n }
open class OpU6 { open fun g(n: Int = defU6b()) = n }
fun defU6b() = 1
fun main() { val a: ApiU6 = ImplU6(); a.get(); OpU6().g() }
