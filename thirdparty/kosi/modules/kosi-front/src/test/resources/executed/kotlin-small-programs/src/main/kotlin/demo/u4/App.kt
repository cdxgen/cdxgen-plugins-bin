package demo.u4
interface LoggingU4 { fun info(s: String) { sinkU4(s) } }
fun sinkU4(s: String) {}
class SvcU4 : LoggingU4 { fun go() { info("x") } }
fun main() { SvcU4().go(); val l = object : LoggingU4 {}; l.info("q") }
