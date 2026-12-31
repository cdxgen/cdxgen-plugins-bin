package demo
// 1 anonymous subclass of abstract class, hook called by the template method
private abstract class Tpl1 { fun go() = hook(); abstract fun hook(): Int }
private fun liveHook1() = t()
private fun one() { object : Tpl1() { override fun hook() = liveHook1() }.go() }
// 1b through a variable
private abstract class Tpl2 { fun go() = hook(); abstract fun hook(): Int }
private fun liveHook2() = t()
private fun two() { val x: Tpl2 = object : Tpl2() { override fun hook() = liveHook2() }; x.go() }
// 1c named subclass
private abstract class Tpl3 { fun go() = hook(); abstract fun hook(): Int }
private fun liveHook3() = t()
private class Named3 : Tpl3() { override fun hook() = liveHook3() }
private fun three() { Named3().go() }
// 1d interface default
private interface Tpl4 { fun go() = hook(); fun hook(): Int }
private fun liveHook4() = t()
private fun four() { object : Tpl4 { override fun hook() = liveHook4() }.go() }
// 1e called in init
private abstract class Tpl5 { init { hook() }; abstract fun hook(): Int }
private fun liveHook5() = t()
private fun five() { object : Tpl5() { override fun hook() = liveHook5() } }
// 1f passed to a function
private abstract class Tpl6 { fun go() = hook(); abstract fun hook(): Int }
private fun liveHook6() = t()
private fun use6(x: Tpl6) = x.go()
private fun six() { use6(object : Tpl6() { override fun hook() = liveHook6() }) }
// 1g returned from a factory, own hook called
private abstract class Tpl7 { fun go() = hook(); open fun hook(): Int = 1 }
private fun liveHook7() = t()
private fun make7() = object : Tpl7() { override fun hook() = liveHook7() }
private fun seven() { make7().go() }
// 1h object declaration
private abstract class Tpl8 { fun go() = hook(); abstract fun hook(): Int }
private fun liveHook8() = t()
private object Named8 : Tpl8() { override fun hook() = liveHook8() }
private fun eight() { Named8.go() }
// 1i local class
private abstract class Tpl9 { fun go() = hook(); abstract fun hook(): Int }
private fun liveHook9() = t()
private fun nine() { class L : Tpl9() { override fun hook() = liveHook9() }; L().go() }
// 1j property of anonymous
private abstract class Tpl10 { fun go() = hook; abstract val hook: Int }
private fun liveHook10() = t()
private fun ten() { object : Tpl10() { override val hook get() = liveHook10() }.go() }
// 1k two levels with named
private abstract class Tpl11 { fun go() = hook(); abstract fun hook(): Int }
private abstract class Mid11 : Tpl11()
private fun liveHook11() = t()
private class Leaf11 : Mid11() { override fun hook() = liveHook11() }
private fun eleven() { listOf(Leaf11()).forEach { it.go() } }
// 1l lazily hold
private abstract class Tpl12 { fun go() = hook(); abstract fun hook(): Int }
private fun liveHook12() = t()
private val held12: Tpl12 = object : Tpl12() { override fun hook() = liveHook12() }
private fun twelve() { held12.go() }
fun main() { one(); two(); three(); four(); five(); six(); seven(); eight(); nine(); ten(); eleven(); twelve() }
