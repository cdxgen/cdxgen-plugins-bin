package demo.s4
class Dl { operator fun getValue(t: Any?, k: kotlin.reflect.KProperty<*>) = 1 }
class H { val a by Dl(); val ali = 1; val b by this::ali }
fun main() { H().b; val al = 1 }
