package demo
internal class Rt4 { constructor() { rc4() }; private fun rc4() {} }
fun byName(n: String) = Class.forName(n)
fun main() { listOf("demo.Rt4").map(Class<*>::getName.let { { s: String -> byName(s) } }).forEach { it.getDeclaredConstructor().newInstance() } }
