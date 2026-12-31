package demo

internal class Vec(val x: Int) : Comparable<Vec>, Iterable<Int> {
    operator fun plus(o: Vec) = Vec(added(o)); private fun added(o: Vec) = x + o.x
    operator fun minus(o: Vec) = Vec(x - o.x)
    operator fun times(n: Int) = Vec(x * n)
    operator fun div(n: Int) = Vec(x / n)
    operator fun rem(n: Int) = Vec(x % n)
    operator fun unaryMinus() = Vec(-x)
    operator fun unaryPlus() = Vec(x)
    operator fun not() = x == 0
    operator fun inc() = Vec(x + 1)
    operator fun dec() = Vec(x - 1)
    operator fun get(i: Int) = at(i); private fun at(i: Int) = x + i
    operator fun invoke(s: String) = called(s); private fun called(s: String) = s + x
    operator fun contains(n: Int) = holds(n); private fun holds(n: Int) = n <= x
    operator fun rangeTo(o: Vec) = span(o); private fun span(o: Vec) = x..o.x
    operator fun rangeUntil(o: Vec) = x until o.x
    operator fun component1() = x
    operator fun component2() = half(); private fun half() = x / 2
    override fun compareTo(other: Vec) = order(other); private fun order(o: Vec) = x.compareTo(o.x)
    override fun iterator() = numbers(); private fun numbers() = (0 until x).iterator()
    override fun equals(other: Any?) = other is Vec && same(other); private fun same(o: Vec) = o.x == x
    override fun hashCode() = hashed(); private fun hashed() = x
    override fun toString() = text(); private fun text() = "v$x"
}
internal class Grid { private val m = HashMap<Pair<Int, Int>, String>(); operator fun set(a: Int, b: Int, v: String) { m[a to b] = kept(v) }; private fun kept(v: String) = v; operator fun get(a: Int, b: Int) = m[a to b] ?: empty(); private fun empty() = "-" }
internal class Bag { val items = mutableListOf<String>(); operator fun plusAssign(s: String) { items += tidy(s) }; private fun tidy(s: String) = s; operator fun minusAssign(s: String) { items.remove(s) } }
internal class Res(private val n: String) : AutoCloseable { fun use() = n; override fun close() { closed() }; private fun closed() {} }
internal class Steps(private val end: Int) { operator fun iterator() = Walk(end); class Walk(private val end: Int) { private var i = 0; operator fun hasNext() = more(); private fun more() = i < end; operator fun next() = i++ } }
private operator fun String.rem(n: Int) = cut(this, n)
private fun cut(s: String, n: Int) = s.take(n)
private operator fun Vec.plus(n: Int) = Vec(x + n)
internal class Num(private val n: Int) : Number() { override fun toInt() = whole(); private fun whole() = n; override fun toDouble() = n.toDouble(); override fun toLong() = n.toLong(); override fun toFloat() = n.toFloat(); override fun toShort() = n.toShort(); override fun toByte() = n.toByte() }

fun main() {
    var v = Vec(3) + Vec(2) - Vec(1); v = v * 3 / 2 % 5; v++; ++v; v--; v += 1
    println("$v ${-v} ${+v} ${!v} ${v[1]} ${v("s")} ${1 in v} ${9 !in v}")
    println((Vec(1)..Vec(3)).sum() + (Vec(1)..<Vec(3)).sum())
    val (a, b) = v; println(a + b)
    println(Vec(1) < Vec(2)); println(listOf(Vec(2), Vec(1)).sorted()); for (n in Vec(2)) print(n)
    println(setOf(Vec(1), Vec(1)).size); println(Vec(1) == Vec(1))
    val g = Grid(); g[1, 2] = "x"; println(g[1, 2] + g[0, 0])
    val bag = Bag(); bag += "a"; bag -= "b"; println(bag.items)
    println(Res("r").use { it.use() })
    for (i in Steps(2)) print(i)
    println("abc" % 2); println(Num(3).toInt())
}
