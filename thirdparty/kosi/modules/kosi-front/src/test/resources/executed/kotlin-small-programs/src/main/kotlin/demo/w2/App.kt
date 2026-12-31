package demo.w2
fun interface Fi2 { fun ap(x: Int): Int; fun tw(x: Int) = ap(tz(x)); fun tz(x: Int) = tzz(x) }
fun tzz(x: Int) = x
private val fi = Fi2 { it }
fun main() { fi.tw(1) }
