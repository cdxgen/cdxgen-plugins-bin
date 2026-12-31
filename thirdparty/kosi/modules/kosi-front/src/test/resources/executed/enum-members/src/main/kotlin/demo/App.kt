package demo
private enum class E1(val f: () -> Int) { A({ live1() }), B(::live1b) }
private fun live1() = t(); 
private fun live1b() = t()
private enum class E2(val f: () -> Int) { A({ live2() }) }
private fun live2() = t()
private enum class E3(val f: () -> Int) { A({ live3() }) }
private fun live3() = t()
private enum class E4(val f: () -> Int) { A({ live4() }) }
private fun live4() = t()
private enum class E5(val f: Int) { A(live5()) }
private fun live5() = t()
private enum class E6 { A { override fun f() = live6() }; abstract fun f(): Int }
private fun live6() = t()
private enum class E7 { A { override fun f() = live7() }; abstract fun f(): Int }
private fun live7() = t()
private enum class E8 { A; init { live8() } }
private fun live8() = t()
private enum class E9 { A { val x = live9() ; override fun toString() = "$x" } }
private fun live9() = t()
private enum class E10(val f: Int) { A(live10()) }
private fun live10() = t()
private enum class E11(val f: Int) { A(live11()); companion object { fun parse(s: String) = entries.first { it.name == s } } }
private fun live11() = t()
fun main() {
  E1.entries.forEach { it.f() }; E2.values().forEach { it.f() }; E3.valueOf("A").f(); enumValueOf<E4>("A").f(); enumValues<E5>()
  E6.A.f(); E7.entries[0].f(); E8.values(); E9.entries.forEach { println(it) }; java.util.EnumSet.allOf(E10::class.java); E11.parse("A")
  JE.main()
}
