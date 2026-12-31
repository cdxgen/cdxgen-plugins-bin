package demo

abstract class Animal(val name: String = unnamed()) { abstract fun sound(): String; open fun speak() = "$name " + sound() + end(); private fun end() = "."; var isLoud = false; set(v) { field = v; loudSet() }; private fun loudSet() {}; val isQuiet get() = quiet(); private fun quiet() = !isLoud; protected open val legs get() = 4; fun walk() = legs }
private fun unnamed() = "none"
fun interface Op { fun run(n: Int): Int; fun twice(n: Int) = run(run(n)) + once(); private fun once() = 0; companion object { @JvmStatic fun plus() = Op { it + step() }; private fun step() = 1; @JvmField val NONE = Op { same(it) }; private fun same(n: Int) = n } }
class Items(private val n: Int) : Iterable<Int>, java.io.Closeable { override fun iterator() = numbers(); private fun numbers() = (0 until n).iterator(); override fun close() { itemsClosed() }; private fun itemsClosed() {}; override fun toString() = shown(); private fun shown() = "items"; operator fun get(i: Int) = i + offset(); private fun offset() = 1; @JvmName("total") fun count2() = totalled(); private fun totalled() = n; @get:JvmName("sizeOf") val size get() = sized(); private fun sized() = n; @JvmField val field = fielded(); private fun fielded() = 1 }
enum class Level { LOW, HIGH { override fun next() = highest(); private fun highest() = HIGH }; open fun next(): Level = after(); private fun after() = HIGH; val label get() = labelled(); private fun labelled() = name.lowercase(); companion object { @JvmStatic fun first() = entries.first(); fun of(n: Int) = entries[index(n)]; private fun index(n: Int) = n } }
object Log { @JvmStatic var level = 0; set(v) { field = v; levelled() }; private fun levelled() {}; fun write(s: String) { written(s) }; private fun written(s: String) {}; const val TAG = "t"; @JvmField val list = listed(); private fun listed() = listOf(1) }
object ByLength : Comparator<String> { override fun compare(a: String, b: String) = compared(a, b); private fun compared(a: String, b: String) = a.length - b.length }
class Outer { inner class In { fun up() = outside() }; private fun outside() = "o"; class Nest { fun free() = nested(); private fun nested() = "n" }; object Only { fun only() = sole(); private fun sole() = "s" }; companion object Factory { fun make() = Outer().also { made() }; private fun made() {} } }
data class Pair3(val a: Int, var b: String = bGiven()) { init { paired() }; private fun paired() {} }
private fun bGiven() = "b"
sealed interface Res { data class Ok(val v: String) : Res; data object Bad : Res { fun why() = because(); private fun because() = "bad" } }
