package demo.s2
fun String.onStr() = this
val String.ext: Int get() = 1
interface Conv { val String.e2: Int get() = 1 }
fun main() { "a".onStr(); "a".ext }
