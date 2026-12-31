package demo
@Retention(AnnotationRetention.RUNTIME) annotation class Nope
@javax.annotation.processing.SupportedOptions("x") internal class Ctl5 { fun act() = 1; companion object { private val LOG = log5() } }
private fun log5() = "l"
fun main() { Class.forName("demo.Ctl" + 5) }
