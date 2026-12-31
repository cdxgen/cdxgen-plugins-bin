package demo.s6
fun higher(f: (Int) -> String): String { return f(1) }
private fun dead() = 1
fun main() { higher { "$it" } }
