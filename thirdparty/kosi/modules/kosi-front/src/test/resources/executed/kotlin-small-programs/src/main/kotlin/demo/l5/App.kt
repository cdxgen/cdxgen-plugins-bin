package demo.l5
internal enum class E1(val n: Int) { A(e1a()) }
private fun e1a() = 1
internal enum class E2(val n: Int) { A(e2a()) { override fun f() = e2f(); private fun e2f() = 1 }; open fun f() = 0 }
private fun e2a() = 1
internal enum class E3(val n: Int) { A(e3a()); init { e3i() }; private fun e3i() {} }
private fun e3a() = 1
fun main() { enumValues<E1>(); java.util.EnumSet.allOf(E2::class.java).forEach { it.f() }; E3::class.java.enumConstants }
