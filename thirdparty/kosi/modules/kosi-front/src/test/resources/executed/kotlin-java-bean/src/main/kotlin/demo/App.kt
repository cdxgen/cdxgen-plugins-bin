package demo
import demo.u.*
import demo.u.Reg.impObj
import demo.u.Reg.pv
import demo.u.Cmp.Companion.impComp
import demo.u.Cmp.Companion.pc
import demo.u.Ent.ONE
import demo.u.aliased as other
import demo.u.plus as add2
internal open class Bs(open val nm: String = dn()) { open fun d(x: Int = dx()) = x; init { ini() }; private fun ini() {} }
private fun dn() = "a"
private fun dx() = 1
internal class Ks : Bs { override fun d(x: Int) = kd(x); private fun kd(x: Int) = x; constructor() : super(ctorArg()) { body() }; private fun body() {}; constructor(i: Int) : this() { b2() }; private fun b2() {} }
private fun ctorArg() = "z"
internal class Fnp { val cb: Function1<Int, Int> = { cbIn(it) }; private fun cbIn(i: Int) = i; val o = object { operator fun invoke(i: Int) = oi(i); private fun oi(i: Int) = i }.let { f -> { i: Int -> f(i) } } }
private fun loc(): Int { fun inner(a: Int = ld()): Int { fun two() = lt()
 return two() + a }; return inner() }
private fun ld() = 1
private fun lt() = 2
private fun vara(vararg f: () -> Int) = f.sumOf { it() }
private fun va1() = 1
private fun va2(x: Int = 3) = va3(x)
private fun va3(x: Int) = x
private fun app(f: () -> Unit) = f()
private fun coerced(): Int = 4
internal var tl: Int = tlI()
  set(v) { field = tls(v) }
private fun tlI() = 1
private fun tls(v: Int) = v
private fun useSetter(f: Function1<Int, Unit>) = f(3)
private inline fun <reified T> nw(vararg a: Any) = T::class.java.declaredConstructors.first().newInstance(*a) as T
private fun lbl(l: List<Int>): Int { l.forEach lit@{ if (it == 1) return@lit; return lb(it) }; return lb0() }
private fun lb(i: Int) = i
private fun lb0() = 0
fun main() {
  val b = Bean.make(); b.nm = "a"; b.nm += "b"; b.nm; b.isOp = true; b.isOp; b.setLis { lis(it) }; Bean.CONSTY
  impObj(); pv = 2; pv += 1; impComp(); pc; ONE.e(); other(); val al = Al(2); al.o(); al.ext; al add2 al; al("s"); val f: Fnn = { Al(3) }; f().o()
  val x: Bs = Ks(1); x.d(); Bs(); Fnp().cb(1); Fnp().o(2); loc(); vara(::va1, ::va2); app(::coerced); useSetter { tl = it }; run { }; lbl(listOf(1, 2)); lbl(listOf()); (if (tl > 0) ::q1 else ::q2)(); run(fun() { anonf() }); with(al) { this("t") }
}
private infix fun Orig.add2(o: Orig) = this
private fun lis(b: Bean) {}
private fun q1() {}
private fun q2() {}
private fun anonf() {}
