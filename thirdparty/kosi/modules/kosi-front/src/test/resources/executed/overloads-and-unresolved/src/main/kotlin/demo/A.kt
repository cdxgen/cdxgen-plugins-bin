package demo
private fun helper() = liveA()
private fun liveA() = t()
fun main() { helper(); other(); third(); sub.main2() ; listOf(1).map(::over); listOf("").map(::over) }
private fun over(i: Int) = liveOvInt()
private fun over(i: String) = liveOvStr()
private fun liveOvInt() = t()
private fun liveOvStr() = t()
private object sub { fun main2() = demo2.go2() }
