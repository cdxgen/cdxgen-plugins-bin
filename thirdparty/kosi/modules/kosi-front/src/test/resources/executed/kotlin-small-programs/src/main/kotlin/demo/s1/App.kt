package demo.s1
internal class Cl<T>(val f: () -> T) : Lazy<T> { override val value: T get() = f(); override fun isInitialized() = false }
fun main() { println(Cl { 1 }.value) }
