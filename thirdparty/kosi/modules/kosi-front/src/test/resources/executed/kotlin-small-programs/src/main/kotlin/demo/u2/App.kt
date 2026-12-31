package demo.u2
interface CodeU2 { val code: Int; fun label() = fmtU2(code) }
fun fmtU2(i: Int) = "$i"
enum class ErrU2(override val code: Int) : CodeU2 { A(1), B(2) }
fun main() { ErrU2.A.label(); val c: CodeU2 = ErrU2.B; println(c.label()) }
