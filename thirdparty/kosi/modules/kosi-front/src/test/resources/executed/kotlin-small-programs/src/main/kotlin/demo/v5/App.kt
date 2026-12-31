package demo.v5
class DepV5 : BaseV5(), java.io.Serializable
open class BaseV5 { init { bv5() }; companion object { val shared = sv5() } }
private fun bv5() {}
private fun sv5() = 1
fun main() { }
