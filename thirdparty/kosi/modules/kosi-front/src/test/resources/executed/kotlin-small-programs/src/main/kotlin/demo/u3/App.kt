package demo.u3
interface LoggingU3 { fun info(s: String) { sinkU3(s) } }
fun sinkU3(s: String) {}
class SvcU3 { fun go() { info("x") }; companion object : LoggingU3 }
fun main() { SvcU3().go() }
