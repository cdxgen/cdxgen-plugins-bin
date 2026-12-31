package demo
private inline fun <reified T : Any> mk(): T = T::class.java.getDeclaredConstructor().newInstance()
internal class ByReif { init { brI() }; private fun brI() {} }
fun main() { mk<ByReif>() }
