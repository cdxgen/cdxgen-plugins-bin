@file:JvmName("Util")
package demo
fun liveTop() = t()
@JvmName("renamed") fun liveRenamed() = t()
internal fun liveInternalTop() = t()
@JvmOverloads fun liveOver(a: Int, b: Int = liveJDef()) = t()
private fun liveJDef() = t()
class Kls { companion object { @JvmStatic fun liveStatic() = t(); fun liveComp() = t(); @JvmField val fld = liveFld(); private fun liveFld() = t(); const val C = 1 }
  var prop: Int = 1; get() = livePropG(); set(v) { field = livePropS() }
  private fun livePropG() = t(); private fun livePropS() = t()
  val isOk: Boolean get() = liveIs() > 0; private fun liveIs() = t()
  @get:JvmName("otherName") val zz: Int get() = liveZz(); private fun liveZz() = t()
  internal fun liveInt() = t()
  @JvmName("ren2") internal fun liveRen2() = t()
}
object Ob { fun liveObj() = t(); @JvmStatic fun liveObjS() = t(); init { liveObjInit() }; private fun liveObjInit() = t() }
var topProp: Int = 1; get() = liveTopG(); set(v) { field = liveTopS() }
private fun liveTopG() = t()
private fun liveTopS() = t()
@get:JvmName("fetchIt") val named: Int get() = liveNamedG()
private fun liveNamedG() = t()
fun String.liveExt() = t()
interface Df { fun liveDefault() = t() }
suspend fun liveSusp() = t()
@JvmName("susp2") suspend fun liveSusp2() = t()
val topInit = liveTopInit()
private fun liveTopInit() = t()
fun interface Fi { fun run(): Int }
fun liveMref() = t()
@JvmName("mrefRen") fun liveMrefRen() = t()
@JvmName("defRen") @JvmOverloads fun liveDefRen(a: Int = 2) = t()
data class Dt(val a: Int) { init { liveDtInit() }; private fun liveDtInit() = t() }
@JvmInline value class V(val x: Int) { fun liveV() = t() }
fun useV(v: V) = v.liveV()
class Gen<T> { fun liveGen(x: T) = t() }
abstract class KBase { abstract val name: Int; fun show() = name }
fun useBase(b: KBase) { b.name }
