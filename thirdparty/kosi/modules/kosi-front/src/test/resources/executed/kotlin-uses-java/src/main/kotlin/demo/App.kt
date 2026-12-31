package demo

import demo.JavaTypes.*

internal class Named : Bean() { override fun getName() = "k" + own(); private fun own() = super.getName(); override fun setSize(n: Int) { super.setSize(sized(n)) }; private fun sized(n: Int) = n }
internal class ByJava(j: Work) : Work by j
internal class Own : Work { override fun work(s: String) = worked(s); private fun worked(s: String) = s }
internal class Gen : Converter<String, Int>() { override fun convert(a: String) = converted(a); private fun converted(a: String) = a.length }
internal class Loop : AbstractLoop() { override fun body(i: Int) { bodied(i) }; private fun bodied(i: Int) {} }
private fun Bean.extended() = name + reached()
private fun reached() = "r"
private typealias B = Bean
@JvmRecord internal data class Rec(val a: Int, val b: Int = other()) { fun sum() = summed(); private fun summed() = a + b }
private fun other() = 1
@JvmInline internal value class Meters(val n: Int) { fun plus(m: Meters) = Meters(added(m)); private fun added(m: Meters) = n + m.n }
private fun walked(m: Meters) = far(m)
private fun far(m: Meters) = m.n
private fun unsigned(n: UInt) = less(n)
private fun less(n: UInt) = n - 1u

fun main() {
    val bean = Bean(); bean.name = "x"; bean.size += 2; bean.isOpen = !bean.isOpen; println(bean.name + bean.size + bean.isOpen + B().extended()); val named: Bean = Named(); named.size = 1; println(named.name)
    println(ByJava(JavaTypes.worker()).work("a") + JavaTypes.run(Own()) + JavaTypes.run { lambda(it) } + JavaTypes.run(::referenced) + JavaTypes.run(Work { made(it) }))
    println(Gen().all(listOf("a")).size); Loop().go(); for (s in Words()) println(s); val (a, b) = Point(1, 2).let { it.x to it.y() }; println(a + b)
    println(when (Color.valueOf("RED")) { Color.RED -> Color.RED.shade(); else -> dark() }); println(Color.values().map { it.shade() }); Closing().use { it.go() }; println("${Shown()}"); println(Shown() == Shown()); println(sortedSetOf(Ranked(2), Ranked(1)).size)
    println(Rec(1).sum()); println(walked(Meters(1).plus(Meters(2)))); println(unsigned(3u)); println(Holder.VALUE + Holder.CONST); println(object : Bean() { override fun getName() = anonymous(); private fun anonymous() = "a" }.name); println(Statics.create().inner.read() + Statics.Nested().also { it.touch() }.read())
    println(JavaTypes.Builder().with(1).with(2).build()); val f = JavaTypes::worker; println(f().work("z")); println(Bean::getName.invoke(bean)); println(listOf(bean).map(Bean::getSize)); println(Sub.inherited()); try { JavaTypes.fails() } catch (e: Odd) { println(e.message) }
}
private fun lambda(s: String) = s
private fun referenced(s: String) = s
private fun made(s: String) = s
private fun dark() = "dark"
