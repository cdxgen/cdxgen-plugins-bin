package demo.s3
@JvmInline value class Idv(val s: String) { init { chk(s) }; fun show() = s; private fun chk(s: String) {} }
class Worker2 { companion object Named { lateinit var late: String } }
fun main() { Idv("a") }
