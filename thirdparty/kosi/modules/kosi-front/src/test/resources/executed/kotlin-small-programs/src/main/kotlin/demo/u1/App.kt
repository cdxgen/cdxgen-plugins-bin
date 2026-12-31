package demo.u1
abstract class BaseU1 { fun load() = readU1(name()); abstract fun name(): String }
fun readU1(s: String) = s
object CfgU1 : BaseU1() { override fun name() = "x" }
fun main() { CfgU1.load() }
