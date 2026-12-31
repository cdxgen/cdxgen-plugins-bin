package demo
internal interface Shape<T : Any> { fun area(t: T): Int; fun base(): Int = baseImpl(); val tag: String get() = tagged() }
private fun baseImpl() = 1
private fun tagged() = "t"
internal open class Common { open fun area(t: String) = commonArea(t); private fun commonArea(t: String) = t.length }
internal enum class Kind : Shape<String> {
  A { override fun area(t: String) = aArea(); private fun aArea() = 1 }, B { override fun area(t: String) = 2; override fun base() = bBase(); private fun bBase() = 3 };
  companion object { @JvmStatic fun pick(n: Int) = picked(n); private fun picked(n: Int) = entries[n] }
}
internal class Both : Common(), Shape<String>
@JvmInline internal value class Meters(val v: Int) : Shape<Int>, Comparable<Meters> { override fun area(t: Int) = metersArea(t); private fun metersArea(t: Int) = v * t; override fun compareTo(other: Meters) = cmp(other); private fun cmp(o: Meters) = v - o.v }
internal sealed interface Ev { fun run(): Int; data class One(val n: Int) : Ev { override fun run() = one(); private fun one() = n }; data object Two : Ev { override fun run() = two(); private fun two() = 2 }; abstract class Mid : Ev { override fun run() = midRun() + extra(); private fun midRun() = 1; abstract fun extra(): Int } }
internal class Leaf : Ev.Mid() { override fun extra() = leafExtra(); private fun leafExtra() = 1 }
internal fun mk(n: Int): Ev = when (n) { 0 -> Ev.One(1); 1 -> Ev.Two; else -> Leaf() }
internal class Wrap(m: Map<String, Ev>) : Ev by m.getValue("x")
internal class Wrap2(n: Int) : Shape<String> by (if (n > 0) choose() else Both()) 
private fun choose(): Shape<String> = Kind.pick(1)
internal class LazyDel { val s: Shape<String> by lazy(LazyThreadSafetyMode.NONE) { made() }; private fun made() = Both() }
internal inline fun <reified T : Any> build(noinline f: () -> T): () -> T { stash.add(f); return { f().also { note(T::class.simpleName) } } }
internal val stash = mutableListOf<() -> Any>()
internal fun note(s: String?) = s.toString()
internal class Escaped { fun hit() = hitInner(); private fun hitInner() = 1 }
private fun fresh() = Escaped()
internal abstract class Node<T> { inner class It(val x: T) : Iterator<T> { var n = 0; override fun hasNext() = more(); private fun more() = n++ < 1; override fun next() = pull(x) }; abstract fun pull(x: T): T; fun it(x: T) = It(x) }
internal class SNode : Node<String>() { override fun pull(x: String) = sPull(x); private fun sPull(x: String) = x + "!" }
internal interface Visitor<R> { fun visitNum(n: Int): R; fun visitAll(l: List<Int>): List<R> = l.map(::visitNum) }
internal object Pr : Visitor<String> { override fun visitNum(n: Int) = num(n); private fun num(n: Int) = "$n" }
internal fun <T, R> T.pipe(f: T.() -> R) = f()
private fun String.shout() = loud(this)
private fun loud(s: String) = s.uppercase()
internal interface A0 { fun go(): Int = a0() ; private fun a0() = 1 }
internal interface B0 : A0 { override fun go(): Int = super.go() + b0(); private fun b0() = 1 }
internal interface C0 { fun go(): Int = c0(); private fun c0() = 5 }
internal class Dia : B0, C0 { override fun go() = super<B0>.go() + super<C0>.go() }
fun main() {
  val s: List<Shape<String>> = listOf(Kind.pick(0), Kind.B, Both()); s.forEach { it.area("x"); it.base(); it.tag }
  J.viaRef(Kind.A); J.viaRef(Both()); println(J.meters(Meters(3))); listOf(Meters(2), Meters(1)).sorted()
  for (i in 0..2) mk(i).run(); Wrap(mapOf("x" to mk(1))).run(); Wrap2(1).area("q"); Wrap2(0).area("q"); LazyDel().s.area("z")
  build { fresh() }().hit(); stash.first()(); for (x in SNode().it("a")) println(x); Pr.visitAll(listOf(1)); "a".pipe(String::shout); val a: A0 = Dia(); a.go()
}
