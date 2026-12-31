package demo.u9
fun interface HandU9 { fun handle(s: String); fun safe(s: String) { try { handle(s) } catch (e: Exception) { failU9(e) } } }
fun failU9(e: Exception) {}
fun doU9(s: String) { error(s) }
class RouterU9 { val hs = mutableListOf<HandU9>(); fun on(h: HandU9) { hs += h }; fun fire() { hs.forEach { it.safe("x") } } }
fun main() { val r = RouterU9(); r.on { doU9(it) }; r.on(::doU9); r.fire() }
