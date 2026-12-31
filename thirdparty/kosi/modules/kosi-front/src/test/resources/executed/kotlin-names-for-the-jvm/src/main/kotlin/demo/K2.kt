package demo
interface Conv { val size: Int; operator fun get(i: Int): String; operator fun plus(o: Conv): Conv = plusIn(o); private fun plusIn(o: Conv) = o; var prop: String; val String.ext: Int get() = extIn(this); private fun extIn(s: String) = s.length }
class ConvImpl : Conv { override val size get() = sz(); private fun sz() = 1; override fun get(i: Int) = gt(i); private fun gt(i: Int) = "$i"; override var prop: String get() = pg(); set(v) { ps(v) }; private fun pg() = ""; private fun ps(v: String) {} }
object Sing { @JvmField val fld = fldInit(); private fun fldInit() = Worker2(); @JvmStatic var st: Int = 0; get() = stg(); set(v) { field = sts(v) }; private fun stg() = 1; private fun sts(i: Int) = i; fun inst() = insIn(); private fun insIn() = 2; const val C = 3 }
class Worker2 { fun work() = workIn(); private fun workIn() = 1; companion object Named { @JvmStatic fun mk() = mkIn(); private fun mkIn() = Worker2(); @JvmField val Z = zz(); private fun zz() = 1; lateinit var late: String } }
class Defs @JvmOverloads constructor(val a: Int = defA(), val b: String = defB()) { @JvmOverloads fun many(x: Int, y: Int = defY(), z: Int = defZ()) = manyIn(x); private fun manyIn(x: Int) = x; private fun defY() = 1; private fun defZ() = 2 }
private fun defA() = 1
private fun defB() = "b"
@get:JvmName("fancy") val renamed: Int get() = renIn()
private fun renIn() = 5
fun String.onStr() = onStrIn(this)
private fun onStrIn(s: String) = s
@JvmInline value class Idv(val s: String) { init { chk(s) }; fun show() = shw(); private fun shw() = s; private fun chk(s: String) {} }
interface HasId { fun id(): Idv = idIn(); private fun idIn() = Idv("q") }
class HasIdImpl : HasId
data class Dt(val x: Int, val y: String) { override fun toString() = dts(); private fun dts() = "" }
fun higher(f: Function1<Int, String>) = f.invoke(1)
fun retLambda(): Function1<Int, Int> = ::rl
private fun rl(i: Int) = i
sealed class Res { object Ok : Res() { fun okk() = okIn(); private fun okIn() = 1 }; class Bad(val m: String) : Res() { fun bad() = badIn(); private fun badIn() = m } }
enum class En(val f: () -> Int) { X({ enx() }), Y(::eny); fun go() = f() }
private fun enx() = 1
private fun eny() = 2
fun <T> gen(t: T, f: java.util.function.Function<in T, String>) = f.apply(t)
suspend fun susp(x: Int) = suspIn(x)
private fun suspIn(x: Int) = x
fun multiAPub(x: Int) = multiA(x)
