@file:JvmName("Tools")
package demo

internal interface Plugin { fun id(): String; fun describe() = "p:" + id() + tail(); private fun tail() = "." ; val rank: Int get() = ranked(); fun ranked() = 1 }
internal abstract class Skeleton { fun build() = head() + body(); protected open fun head() = "h"; protected abstract fun body(): String }
internal class Maker @JvmOverloads constructor(val name: String = named(), val n: Int = 1) { @JvmOverloads fun make(times: Int = often(), extra: String = "") = name.repeat(times) + extra; private fun often() = 2; companion object { @JvmStatic fun of(s: String) = Maker(cleaned(s)); private fun cleaned(s: String) = s.trim(); @JvmField val DEFAULT = Maker("d"); fun plain() = "plain" } }
private fun named() = "m"
internal object Registry { private val all = ArrayList<Plugin>(); fun add(p: Plugin): Registry { checked(p); all.add(p); return this }; private fun checked(p: Plugin) {}; @JvmStatic fun size() = all.size; val first get() = found(); private fun found() = all.first().describe() }
internal fun String.tagged(tag: String = "t") = tag + this
internal var setting = 0; set(value) { field = limited(value) }
private fun limited(n: Int) = minOf(n, 9)
internal fun apply(f: (String) -> String) = f("x")
internal data class Row(val a: Int, val b: String) { fun sum() = a + size(); private fun size() = b.length }
internal enum class Mode { ON { override fun flip() = turned() ; private fun turned() = OFF }, OFF { override fun flip() = ON }; abstract fun flip(): Mode }
internal class Flag(var isOpen: Boolean) { val state get() = if (isOpen) opened() else "shut"; private fun opened() = "open" }
@Throws(java.io.IOException::class) internal fun risky(): Int = throw java.io.IOException(cause())
private fun cause() = "io"
internal fun viaJava(): String {
    val direct = JavaSide.call { s -> back(s) }; val made = JavaSide.supply(::given)
    val sub = object : JavaSide.Hook() { override fun on(e: String) = event(e); private fun event(e: String) = e + own() }
    return direct + made + sub.fire() + JavaSide().value + JavaSide.Kind.A.label() + JavaSide.of(1).value
}
private fun back(s: String) = "b$s"
private fun given() = "g"
private fun own() = "o"
