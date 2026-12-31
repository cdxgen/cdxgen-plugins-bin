package demo.u
internal object Reg { fun impObj() = impIn(); private fun impIn() = 1; var pv: Int get() = pg(); set(v) { ps(v) }; private fun pg() = 1; private fun ps(v: Int) {} }
internal class Cmp { companion object { fun impComp() = icIn(); private fun icIn() = 1; val pc get() = pcIn(); private fun pcIn() = 2 } }
internal enum class Ent { ONE { override fun e() = one(); private fun one() = 1 }; abstract fun e(): Int }
internal fun aliased() = alIn()
private fun alIn() = 1
internal class Orig(val x: Int) { fun o() = oIn(); private fun oIn() = x }
internal typealias Al = Orig
internal typealias Fnn = () -> Orig
internal val Orig.ext: Int get() = extIn()
private fun extIn() = 3
internal operator fun Orig.plus(o: Orig) = plIn(o)
private fun plIn(o: Orig) = o
internal operator fun Orig.invoke(s: String) = invIn(s)
private fun invIn(s: String) = s
