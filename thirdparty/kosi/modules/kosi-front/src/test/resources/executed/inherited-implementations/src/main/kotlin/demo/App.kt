package demo
// intersection override
private open class B1 { open fun go() = live1(); private fun live1() = t() }
private interface I1 { fun go(): Int }
private class C1 : B1(), I1
private fun one() { val i: I1 = C1(); i.go() }
private open class B2 { open val go get() = live2(); private fun live2() = t() }
private interface I2 { val go: Int }
private class C2 : B2(), I2
private fun two() { val i: I2 = C2(); i.go }
abstract class B3 { fun go() = live3(); private fun live3() = t() }
interface I3 { fun go(): Int }
class C3 : B3(), I3
private fun use3(i: I3) = i.go()
private fun three() { use3(C3()) }
fun main() { one(); two(); three(); J.main() }
