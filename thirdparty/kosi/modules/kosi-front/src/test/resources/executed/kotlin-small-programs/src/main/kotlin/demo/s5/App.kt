package demo.s5
fun higher(f: (Int) -> String) = f(1)
private fun dead() = 1
fun main() { higher { "$it" } }
