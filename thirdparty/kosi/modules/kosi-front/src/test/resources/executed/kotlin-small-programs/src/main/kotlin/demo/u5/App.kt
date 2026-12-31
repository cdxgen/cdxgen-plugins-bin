package demo.u5
abstract class HU5 { open fun run() { stepU5() } }
fun stepU5() {}
fun mkU5(): HU5 = object : HU5() {}
fun main() { mkU5().run() }
