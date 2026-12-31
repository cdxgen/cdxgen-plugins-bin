package demo
abstract class Pub { fun go() = hook(); abstract fun hook(): Int }
class PubImpl : Pub() { override fun hook() = live1() }
private fun live1() = t()
internal abstract class Int2 { fun go() = this.hook(); abstract fun hook(): Int }
internal class Int2Impl : Int2() { override fun hook() = live2() }
private fun live2() = t()
abstract class Pub3 { fun go(): Int { return hook() }; protected abstract fun hook(): Int }
class Pub3Impl : Pub3() { override fun hook() = live3() }
private fun live3() = t()
abstract class Pub4 { abstract fun hook(): Int }
class Pub4Impl : Pub4() { override fun hook() = live4() }
private fun live4() = t()
fun use4(p: Pub4) = p.hook()
open class Pub5 { fun go() = hook(); open fun hook(): Int = 1 }
class Pub5Impl : Pub5() { override fun hook() = live5() }
private fun live5() = t()
fun main() { PubImpl().go(); Int2Impl().go(); Pub3Impl().go(); use4(Pub4Impl()); Pub5Impl().go(); J.main() }
