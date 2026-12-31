package demo
import kotlin.reflect.KProperty
import demo.renamedOver as zed

private open class Base1 { open fun liveInherited() = t() }
private interface Going { fun liveInherited(): Int }
private class Both : Base1(), Going

private abstract class Tpl { fun go() = liveHook(); abstract fun liveHook(): Int; open fun liveDefault() = t() }
private interface Def { fun liveIfaceDefault() = t() }
private class UsesSuper : Def { override fun liveIfaceDefault() = super.liveIfaceDefault() }

private fun interface Op { fun run(): Int }
private fun liveSamRef() = t()
private fun liveSamLambda() = t()

private class Boxed(val x: Int) { fun liveBoxed() = t() }
private class Hidden private constructor(val x: Int) { companion object { operator fun invoke(x: Int): Hidden { liveCompInvoke(); return Hidden(x) }; private fun liveCompInvoke() = t() }; fun liveHidden() = t() }

private enum class K(val f: () -> Int) { A({ liveEnumLambda() }), B(::liveEnumRef); companion object { val m = liveEnumComp() } }
private fun liveEnumLambda() = t()
private fun liveEnumRef() = t()
private fun liveEnumComp() = t()
private enum class Body { X { override fun f() = liveEnumBody() }; abstract fun f(): Int; private fun q() = 1 }
private fun liveEnumBody() = t()

private class Prov { operator fun provideDelegate(a: Any?, p: KProperty<*>): Prov { liveProvide(); return this }; operator fun getValue(a: Any?, p: KProperty<*>): Int = liveGet(); operator fun setValue(a: Any?, p: KProperty<*>, v: Int) { liveSet() } 
  private fun liveProvide() = t(); private fun liveGet() = t(); private fun liveSet() = t() }
private var delegated by Prov()
private val liveBack get() = t()
private val viaRef by ::liveBack
private class Outer { inner class Inner { fun liveInner() = t(); val made = liveOuter() }; private fun liveOuter() = t() }
private class Rng { operator fun contains(i: Int): Boolean = liveContains() > 0; private fun liveContains() = t()
  operator fun rangeTo(o: Rng) = liveRange(); private fun liveRange() = t()
  operator fun unaryMinus() = liveNeg(); private fun liveNeg() = t()
  operator fun inc(): Rng { liveInc(); return this }; private fun liveInc() = t()
  operator fun get(i: Int): Int = liveIndex(); private fun liveIndex() = t()
  operator fun set(i: Int, v: Int) { liveIndexSet() }; private fun liveIndexSet() = t()
  operator fun compareTo(o: Rng): Int = liveCompare(); private fun liveCompare() = t()
  operator fun plusAssign(i: Int) { livePlusAssign() }; private fun livePlusAssign() = t()
  operator fun iterator(): It = liveIter(); private fun liveIter(): It { t(); return It() }
  operator fun component1() = liveComp(); private fun liveComp() = t()
}
private class It { var n = 0; operator fun hasNext(): Boolean { liveHasNext(); return n++ < 1 }; private fun liveHasNext() = t(); operator fun next(): Rng { liveNext(); return Rng() }; private fun liveNext() = t() }
private var liveLambdaProp: () -> Int = { liveInProp() }
private fun liveInProp() = t()
private val table = mapOf("k" to ::liveInMap, "l" to { liveInMapLambda() })
private fun liveInMap() = t()
private fun liveInMapLambda() = t()
private fun withDefault(a: Int = liveDef(), b: Int = a + liveDef2()) = a + b
private fun liveDef() = t()
private fun liveDef2() = t()
private open class DefOver { open fun f(x: Int = liveDefOver()) = x }
private class DefOver2 : DefOver() { override fun f(x: Int) = x + liveOver2() }
private fun liveDefOver() = t()
private fun liveOver2() = t()
private inline fun <reified T : Any> make(): T = T::class.java.getDeclaredConstructor().newInstance()
private class Made { fun liveMade() = t() }
private data class D(val a: Int) { init { liveDataInit() } }
private fun liveDataInit() = t()
private typealias Al = Aliased
private class Aliased { fun liveAliased() = t() }
private fun Int.liveExt() = t()
fun renamedOver(i: Int) = liveR1()
fun renamedOver(s: String) = liveR2()
private fun liveR1() = t()
private fun liveR2() = t()
private fun Any?.liveNullExt() = t()
private infix fun Int.liveInfix(o: Int) = t()
private fun liveLocalUser(): Int { fun liveLocal(): Int { return t() }
 val r = ::liveLocal; return r() }
private object Obj { init { liveObjInit() }; val z = 1; var w = 0; set(v) { liveObjSet(); field = v }; private fun liveObjSet() = t() }
private fun liveObjInit() = t()
private abstract class AnonBase { init { liveAnonBase() }; abstract fun f(): Int; fun liveNonAbstract() = f() }
private fun liveAnonBase() = t()
private fun liveAnonF() = t()
private sealed class S { abstract fun f(): Int; class S1 : S() { override fun f() = liveS1() }; data object S2 : S() { override fun f() = liveS2() } }
private fun liveS1() = t()
private fun liveS2() = t()
private suspend fun liveSuspend() = t()
private fun liveSeq() = t()
private lateinit var late: LateC
private class LateC { fun liveLate() = t() }
private var acc = 0; get() = liveAcc(); set(v) { field = v + liveAccSet() }
private fun liveAcc() = t()
private fun liveAccSet() = t()
private class PropRef { val p get() = livePropRef(); private fun livePropRef() = t(); var s = 1; set(v) { liveSetRef() }; private fun liveSetRef() = t() }
private fun liveObserved() = t()
private fun liveBoundRef(i: Int) = t()
private class Bnd { fun liveBound(i: Int) = t(); fun it2() = listOf(1).map(::liveBound) ; fun it3() = listOf(1).map(this::liveBound2); fun liveBound2(i: Int) = t() }
private fun liveCtorRefUser() = listOf(1).map(::Boxed2).first().liveB2()
private class Boxed2(val x: Int) { fun liveB2() = t() }
private interface P<T> { fun on(t: T): Int }
private class PI : P<String> { override fun on(t: String) = liveGeneric() }
private fun liveGeneric() = t()
private fun <T> call(p: P<T>, t: T) = p.on(t)
private class ByLazy { val v by lazy(::liveLazyRef) ; private fun liveLazyRef() = t() }
private fun liveElvis() = t()
private fun liveCatch() = t()
private fun liveWhenSubj() = t()
private fun liveLabel() = t()
private class CB : () -> Int { override fun invoke() = liveInvokeCls() }
private fun liveInvokeCls() = t()
private fun liveHO(f: Int.() -> Int) = 1.f()
private fun liveRecv() = t()
private annotation class An

fun main() {
  val g: Going = Both(); g.liveInherited()
  val tp = object : Tpl() { override fun liveHook() = t() }; tp.go(); tp.liveDefault()
  UsesSuper().liveIfaceDefault()
  Op(::liveSamRef).run(); Op { liveSamLambda() }.run()
  Boxed(1).liveBoxed(); Hidden(1).liveHidden()
  K.entries.forEach { it.f() }; Body.valueOf("X").f()
  delegated = 2; println(delegated); println(viaRef)
  Outer().Inner().liveInner()
  var r = Rng(); 1 in r; when (1) { in r -> {}; else -> {} }; r..r; -r; r++; r[0] = r[1]; r < r; r += 1; for ((x) in r) { println(x) }
  liveLambdaProp(); table.values.forEach { (it as () -> Int)() }
  withDefault(); val dO: DefOver = DefOver2(); dO.f(); DefOver().f()
  make<Made>().liveMade(); D(1).copy(a = 2); Al().liveAliased(); 1.liveExt(); zed(1); zed("a"); null.liveNullExt(); 1 liveInfix 2
  liveLocalUser(); println(Obj.z); Obj.w = 1
  (object : AnonBase() { override fun f() = liveAnonF() }).liveNonAbstract()
  listOf(S.S1(), S.S2).forEach { it.f() }
  kotlinx.coroutines.runBlocking { liveSuspend() }; sequence { yield(liveSeq()) }.toList()
  late = LateC(); late.liveLate(); acc = acc + 1
  listOf(PropRef()).map(PropRef::p); PropRef()::s.set(2)
  var ob by kotlin.properties.Delegates.observable(1) { _, _, _ -> liveObserved() }; ob = 3
  listOf(1).map(::liveBoundRef); Bnd().it2(); Bnd().it3(); liveCtorRefUser(); call(PI(), "a"); ByLazy().v
  null ?: liveElvis(); try { error("") } catch (e: Exception) { liveCatch() }
  when (val q = liveWhenSubj()) { 1 -> {} }; run lab@{ return@lab liveLabel() }; CB()(); liveHO { liveRecv() }
}
