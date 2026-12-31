package demo

import java.util.function.Supplier

private fun defaults(a: Int, b: Int = more(a)) = a + b
private fun more(n: Int) = n
private fun many(vararg n: Int) = n.sum()
private fun returns(n: Int): Int { noticed(n); return n }
private fun noticed(n: Int) {}
internal class Point(val x: Int, val y: Int = other()) { fun moved(n: Int) = Point(x + n); inner class Mark { fun at() = where() }; private fun where() = x; companion object { fun of(n: Int) = Point(start(n)); private fun start(n: Int) = n; val zero by lazy { of(0) } } }
private fun other() = 1
internal object Tools { fun tool(n: Int) = used(n); private fun used(n: Int) = n; @JvmStatic fun fixed() = still(); private fun still() = 2 }
private val table: Map<String, (Int) -> Any> = mapOf("of" to Point::of, "tool" to Tools::tool, "ctor" to { Point(it) })
private val handlers = listOf(Point::x, Point::y)
private var current: () -> Unit = ::initial
private fun initial() { current = ::following }
private fun following() {}
private fun <T> apply(value: T, f: T.() -> Any) = value.f()
private fun Point.extended() = reached(x)
private fun reached(n: Int) = n
private fun pass(f: (Int) -> Unit) { f(1) }
private fun callable(): (Int) -> Int { fun local(n: Int): Int { return deep(n) }; return ::local }
private fun deep(n: Int) = n + 2
private fun java(s: Supplier<String>) = s.get()
private fun given() = "given"
internal open class Parent { open fun hello() = "parent"; fun hold(): () -> String = ::hello }
internal class Child : Parent() { override fun hello() = child(); private fun child() = "child"; fun upper(): () -> String = { super.hello() } }
private fun choose(n: Int) = when (n) { 0 -> ::zeroth; else -> ::others }
private fun zeroth() = "0"
private fun others() = "n"
private class Bus { private val all = mutableMapOf<String, MutableList<(String) -> Unit>>(); fun on(k: String, f: (String) -> Unit) = apply { all.getOrPut(k) { fresh() } += f }; private fun fresh() = mutableListOf<(String) -> Unit>(); fun send(k: String) = all[k]?.forEach { it(k) } }
private fun first(s: String) {}
private class Listener { fun heard(s: String) { noted(s) }; private fun noted(s: String) {} }
private fun interface Handler<T> { fun handle(t: T): T; companion object { fun <T> chain(vararg h: Handler<T>) = Handler<T> { t -> h.fold(t) { acc, x -> x.handle(acc) } } } }
private fun trimmed(s: String) = s.trim()
private fun <A, B, C> then(f: (A) -> B, g: (B) -> C): (A) -> C = { g(f(it)) }

fun main() {
    println(listOf(1).map(::defaults)); println(listOf(1).map(::many)); pass(::returns); println(listOf(1).map(::Point).size)
    println(table.values.map { it(1) }.size); println(handlers.map { it(Point(1)) }); current(); current()
    println(apply(Point(1), Point::extended)); println(Point(3).Mark().at()); println(Point(1).let(Point::Mark).at()); println(callable()(1))
    println(java(::given)); println(java { given2() }); println(Child().hold()() + Child().upper()()); println(choose(0)() + choose(1)())
    val l = Listener(); Bus().on("a", ::first).on("a", l::heard).on("a") { inline(it) }.send("a")
    println(Handler.chain<String>({ it }, ::trimmed, { bracketed(it) }).handle(" a ")); println(then(::trimmed, String::length)(" b ")); println(Point.zero.x)
    val block: suspend () -> Int = { suspended() }; println(kotlinx.coroutines.runBlocking { block() }); println(Tools::fixed.name + Tools.fixed())
    println(listOf("b", "a").sortedWith(Comparator { a, b -> ordered(a, b) })); println(listOf(1).fold(0, ::sum)); println(run(fun(): String { return anonymous() }))
    val nested = { { inner() } }; println(nested()()); println(mutableListOf(1).apply { replaceAll(::replaced) }); println(::later.invoke(1)); println((Point::moved)(Point(1), 2).x)
}
private fun given2() = "given2"
private fun inline(s: String) {}
private fun bracketed(s: String) = "[$s]"
private suspend fun suspended() = 9
private fun ordered(a: String, b: String) = a.compareTo(b)
private fun sum(a: Int, b: Int) = a + b
private fun anonymous() = "anonymous"
private fun inner() = "inner"
private fun replaced(n: Int) = n
private fun later(n: Int) = n
