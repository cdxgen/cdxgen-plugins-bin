package demo.w1
interface Visitor1<R> { fun visitNum(n: Int): R; fun visitAll(l: List<Int>): List<R> = l.map(::visitNum) }
object Pr1 : Visitor1<String> { override fun visitNum(n: Int) = num(n); fun num(n: Int) = "$n" }
fun main() { Pr1.visitAll(listOf(1)) }
