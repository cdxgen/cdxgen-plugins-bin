package demo

private class Task(val name: String = initial()) { fun run() = name; fun String.wrapped() = "<" + this + mark() + ">"; private fun mark() = "*"; fun show() = name.wrapped() }
private fun initial() = "task"
private fun defaults(a: Int = first(), b: Int = second(a)) = a + b
private fun first() = 1
private fun second(n: Int) = n + 1
private fun String.shout() = uppercase()
private val String.half get() = take(cut(length))
private fun cut(n: Int) = n / 2
private infix fun Int.over(other: Int) = this / other
private tailrec fun count(n: Int): Int = if (n <= 0) end() else count(n - 1)
private fun end() = 0
private inline fun <reified T> kind(value: Any) = if (value is T) yes() else no()
private fun yes() = "yes"
private fun no() = "no"
private inline fun both(crossinline a: () -> Unit, noinline b: () -> Unit) { val r = Runnable { a() }; r.run(); b() }
private fun inA() {}
private fun inB() {}
private fun joined(vararg parts: String) = parts.joinToString(transform = ::trimmed)
private fun trimmed(s: String): CharSequence = s.trim()
private fun <T, R> pipe(value: T, vararg steps: (T) -> R): List<R> = steps.map { it(value) }
private class Html { private val parts = StringBuilder(); fun body(block: Html.() -> Unit) { open(); block(); close() }; operator fun String.unaryPlus() { parts.append(clean(this)) }; private fun open() { parts.append("<b>") }; private fun close() { parts.append("</b>") }; private fun clean(s: String) = s; override fun toString() = parts.toString() }
private fun html(block: Html.() -> Unit) = Html().apply(block)
private fun outer(n: Int): Int {
    fun helper(k: Int): Int = if (k == 0) leaf() else helper(k - 1)
    class Local(val x: Int) { fun value() = helper(x) + inner(); private fun inner() = 1 }
    val anonymous = fun(x: Int): Int = Local(x).value()
    return anonymous(n)
}
private fun leaf() = 7
private fun choose(flag: Boolean): (Int) -> Int = if (flag) ::plus1 else { x -> times2(x) }
private fun plus1(n: Int) = n + 1
private fun times2(n: Int) = n * 2
private fun Int.toText(): String = "n$this"
private class Counter { var n = 0; private set; fun next(): Counter { n = step(n); return this }; private fun step(i: Int) = i + 1 }
private fun later(): () -> String { val text by lazy { computed() }; return { text } }
private fun computed() = "computed"
private typealias Check = (String) -> Boolean
private val isShort: Check = { limit(it) }
private fun limit(s: String) = s.length < 3
private fun nothing(): Nothing = throw failure()
private fun failure() = IllegalStateException(reason())
private fun reason() = "expected"
private fun jump(items: List<Int>): Int { items.forEach label@{ if (skip(it)) return@label; if (stop(it)) return it }; return last() }
private fun skip(n: Int) = n == 1
private fun stop(n: Int) = n == 9
private fun last() = -1

fun main() {
    println(Task().run() + Task("x").show())
    println(defaults() + defaults(b = 3) + defaults(a = 2))
    println("ab".shout() + "abcd".half + (6 over 2) + count(3))
    println(kind<String>("s") + kind<Int>("s"))
    both({ inA() }, ::inB)
    println(joined(*arrayOf("a ", "b")))
    println(pipe(3, Int::toText, { it.toText() }))
    println(html { body { +"text" } })
    println(outer(2))
    println(choose(true)(1) + choose(false)(2))
    println(generateSequence(Counter()) { it.next().takeIf { c -> c.n < 3 } }.count())
    println(later()())
    println(listOf("a", "abcd").filter(isShort))
    println(runCatching { nothing() }.exceptionOrNull()?.message)
    println(jump(listOf(1, 2)))
    val make: (String) -> Task = ::Task; println(make("made").run())
    val bound = Task("bound")::run; println(bound())
    val name = Task::name; println(name(Task("prop")))
}
