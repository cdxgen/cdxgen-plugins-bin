package demo

internal sealed interface Shape { fun area(): Int; fun twice() = area() * scale(); fun scale(): Int = 2 }
internal class Square(private val side: Int) : Shape { override fun area() = side * side }
internal class Circle : Shape { override fun area() = round(3); private fun round(n: Int) = n; override fun scale() = 3 }

internal abstract class Step {
    fun run(): String { before(); return work() + after() }
    protected open fun before() { log() }
    protected abstract fun work(): String
    protected open fun after() = "."
    private fun log() {}
}
internal class First : Step() { override fun work() = "first"; override fun before() { super.before(); mark() }; private fun mark() {} }
internal open class Second : Step() { override fun work() = "second"; override fun after() = suffix(); open fun suffix() = "!" }
internal class Third : Second() { override fun suffix() = "?" }

internal interface Left { fun name() = "left" }
internal interface Right { fun name() = "right" }
internal class Both : Left, Right { override fun name() = super<Left>.name() + super<Right>.name() }

internal interface Store<T> { fun put(value: T): T; fun all(): List<T> }
internal class Memory<T : Any> : Store<T> { private val kept = mutableListOf<T>(); override fun put(value: T): T { kept.add(value); return value }; override fun all(): List<T> = kept }
internal class Logged<T>(private val inner: Store<T>) : Store<T> by inner { override fun put(value: T): T { note(); return inner.put(value) }; private fun note() {} }

internal fun interface Rule { fun check(text: String): Boolean; fun not(): Rule = Rule { !check(it) } }
internal class Limits(private val rule: Rule) { fun test(text: String) = rule.check(text) }

internal open class Base { open val label: String get() = plain(); private fun plain() = "base"; open var level = 0 }
internal class Derived : Base() { override val label: String get() = super.label + own(); private fun own() = "derived"; override var level: Int = 1; get() = field + extra(); set(value) { field = clean(value) }; private fun extra() = 1; private fun clean(n: Int) = n }

internal interface Visitor<R> { fun number(n: Int): R; fun sum(a: Node, b: Node): R }
internal sealed class Node { abstract fun <R> accept(visitor: Visitor<R>): R }
internal class Num(val n: Int) : Node() { override fun <R> accept(visitor: Visitor<R>) = visitor.number(n) }
internal class Sum(val a: Node, val b: Node) : Node() { override fun <R> accept(visitor: Visitor<R>) = visitor.sum(a, b) }
internal object Eval : Visitor<Int> { override fun number(n: Int) = n; override fun sum(a: Node, b: Node) = a.accept(this) + b.accept(this) }
internal class Show : Visitor<String> { override fun number(n: Int) = "$n"; override fun sum(a: Node, b: Node) = a.accept(this) + "+" + b.accept(this) }

internal abstract class Registry { private val handlers = mutableListOf<() -> Unit>(); init { register() }; protected abstract fun register(); protected fun add(f: () -> Unit) { handlers += f }; fun fire() = handlers.forEach { it() } }
internal class Handlers : Registry() { override fun register() { add(::hidden); add { shown() } }; private fun hidden() {}; private fun shown() {} }

fun main() {
    val shapes = listOf(Square(2), Circle())
    println(shapes.sumOf { it.twice() })
    println(when (val s: Shape = shapes.first()) { is Square -> square(s); is Circle -> circle(s) })
    listOf(First(), Second(), Third()).forEach { println(it.run()) }
    println(Both().name())
    val store: Store<String> = Logged(Memory())
    store.put("a"); println(store.all())
    println(Limits { long(it) }.test("abc")); println(Limits(Rule { long(it) }.not()).test("abc"))
    println(Limits(::short).test("abc"))
    val base: Base = Derived(); base.level = 4; println(base.label + base.level)
    val tree = Sum(Num(1), Num(2)); println(tree.accept(Eval)); println(tree.accept(Show()))
    Handlers().fire()
}
private fun square(s: Square) = s.area()
private fun circle(s: Circle) = s.area()
private fun long(s: String) = s.length > 2
private fun short(s: String) = s.length < 2
