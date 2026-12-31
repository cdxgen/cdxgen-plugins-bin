package demo
private fun live1() = t()
internal interface Q { fun q(): Int }
internal enum class Cn : Q { A { override fun q() = live1() } }
fun main() { val x: Q = Cn.A; x.q() }
