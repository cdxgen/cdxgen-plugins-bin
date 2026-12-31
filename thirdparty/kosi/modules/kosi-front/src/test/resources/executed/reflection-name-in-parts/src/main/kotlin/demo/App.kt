package demo
private const val P = "demo.App"
internal class Aa { fun h1() = hh1(); private fun hh1() = 1; fun runIt() = ri(); private fun ri() = 1; fun h2() = hh2(); private fun hh2() = 1 }
fun main() { val o = Aa(); println(o.javaClass); val c = Aa::class.java; c.getMethod("h" + 1).invoke(o); c.getMethod("run".plus("It")).invoke(o); c.getMethod("h${2}").invoke(o) }
