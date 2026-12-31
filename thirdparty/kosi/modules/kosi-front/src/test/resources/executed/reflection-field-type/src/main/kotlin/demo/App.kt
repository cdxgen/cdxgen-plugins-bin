package demo
internal class Holder { @JvmField var k: E4? = null; @JvmField var j: J4? = null }
internal enum class E4(val n: Int) { A(e4a()) }
private fun e4a() = 1
internal object J4 { val x = j4(); private fun j4() = 1 }
fun main() { for (f in Holder::class.java.declaredFields) { val t = f.type; Class.forName(t.name) } }
