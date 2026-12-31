package demo
import kotlinx.coroutines.*
import kotlin.coroutines.*
import kotlin.coroutines.intrinsics.*
import kotlin.properties.*
import kotlin.reflect.KProperty
internal class MyDisp : CoroutineDispatcher() { override fun dispatch(context: CoroutineContext, block: Runnable) { enq(block) }; private fun enq(b: Runnable) = b.run(); override fun isDispatchNeeded(context: CoroutineContext) = need(); private fun need() = true }
internal class Tag(val s: String) : AbstractCoroutineContextElement(Tag), ThreadContextElement<String> { companion object Key : CoroutineContext.Key<Tag>; override fun updateThreadContext(context: CoroutineContext) = upd(); private fun upd() = "o"; override fun restoreThreadContext(context: CoroutineContext, oldState: String) { rest(oldState) }; private fun rest(s: String) {} }
internal class Cont : Continuation<Int> { override val context: CoroutineContext get() = ctx(); private fun ctx() = EmptyCoroutineContext; override fun resumeWith(result: Result<Int>) { got(result) }; private fun got(r: Result<Int>) {} }
private suspend fun raw(): Int = suspendCoroutine { c -> reg(c) }
private fun reg(c: Continuation<Int>) = c.resume(4)
private suspend fun low(): Int = suspendCoroutineUninterceptedOrReturn { c -> lowBody(); 7 }
private fun lowBody() {}
private suspend fun canc(): Int = suspendCancellableCoroutine { c -> c.invokeOnCancellation { cancd() }; c.cancel() }
private fun cancd() {}
internal class Interc : AbstractCoroutineContextElement(ContinuationInterceptor), ContinuationInterceptor { override fun <T> interceptContinuation(continuation: Continuation<T>): Continuation<T> = wr(continuation); private fun <T> wr(c: Continuation<T>) = c }
internal class Mat { val d = IntArray(4); operator fun get(i: Int, j: Int) = gg(i, j); private fun gg(i: Int, j: Int) = d[i * 2 + j]; operator fun set(i: Int, j: Int, v: Int) = ss(i, v); private fun ss(i: Int, v: Int) { d[i] = v }; operator fun unaryMinus() = um(); private fun um() = this; operator fun inc() = ic(); private fun ic() = this; operator fun contains(v: Int) = co(v); private fun co(v: Int) = d.contains(v); operator fun rangeTo(o: Mat) = rt(); private fun rt() = 1..2; operator fun plusAssign(v: Int) { pa(v) }; private fun pa(v: Int) {}; operator fun invoke(b: () -> Unit) { iv(); b() }; private fun iv() {}; operator fun component1() = c1(); private fun c1() = 1; operator fun component2() = 2; operator fun iterator() = itr(); private fun itr() = d.iterator(); override fun equals(other: Any?) = eqq(); private fun eqq() = true; override fun hashCode() = hh(); private fun hh() = 1 }
internal class Dl(val p: String) { operator fun getValue(t: Any?, k: KProperty<*>) = gv(k.name); private fun gv(n: String) = p + n; operator fun setValue(t: Any?, k: KProperty<*>, v: String) { sv(v) }; private fun sv(v: String) {} }
internal class Pv { operator fun provideDelegate(t: Any?, k: KProperty<*>) = pd(k.name); private fun pd(n: String) = Dl(n) }
internal class Hold { var a by Pv(); var o: Int by Delegates.observable(ini()) { _, _, n -> obs(n) }; var ve by Delegates.vetoable(1) { _, _, n -> vet(n) }; private fun obs(n: Int) {}; private fun vet(n: Int) = n > 1; val m: String by mp; val b by this::ali; val ali get() = alg(); private fun alg() = 3; var cu = 1; get() = cg(field); set(v) { field = cs(v) }; private fun cg(i: Int) = i; private fun cs(i: Int) = i; lateinit var li: String }
private val mp = mapOf("m" to mval())
private fun mval() = "v"
private fun ini() = 0
internal class CustomLazy<T>(val f: () -> T) : Lazy<T> { override val value: T get() = lz(); private fun lz() = f(); override fun isInitialized() = false }
private val cl by CustomLazy { lzv() }
private fun lzv() = 9
internal class Dsl { fun row(f: Dsl.() -> Unit) { f() }; operator fun String.unaryPlus() = txt(this); private fun txt(s: String) {}; infix fun String.to2(o: String) = inf(this); private fun inf(s: String) {} }
private fun dsl(f: Dsl.() -> Unit) = Dsl().apply(f)
private tailrec fun tr(n: Int): Int = if (n == 0) trEnd() else tr(n - 1)
private fun trEnd() = 0
private fun dflt(a: Int = da(), b: () -> Int = { db(a) }, c: Int = b()) = c
private fun da() = 1
private fun db(a: Int) = a
internal fun interface Fi { fun ap(x: Int): Int; fun tw(x: Int) = ap(ap(x)) }
private val fi = Fi { fiB(it) }
private fun fiB(i: Int) = i
private fun anon(): Any = object : Comparable<Int>, Runnable { val q = aq(); private fun aq() = 1; override fun compareTo(other: Int) = act(); private fun act() = 0; override fun run() { arun() }; private fun arun() {} }
private fun whenSubj(x: Any) = when (val y = subj(x)) { is String -> ws(y); in rng() -> wi(); else -> we() }
private fun subj(x: Any) = x
private fun rng() = listOf<Any>(1)
private fun ws(s: String) {}
private fun wi() {}
private fun we() {}
private fun el(s: String?) = s?.let { nn(it) } ?: nl()
private fun nn(s: String): String? = null
private fun nl() = "n"
private fun tc(): Int { try { throw ise() } catch (e: IllegalStateException) { cat() } finally { fin() }; return 1 }
private fun ise() = IllegalStateException("x")
private fun cat() {}
private fun fin() {}
private inline fun crossi(crossinline f: () -> Unit) = Runnable { f() }
private fun crossed() {}
private fun <T : Comparable<T>> mx(a: T, b: T) = if (a > b) a else b
internal class Cm(val n: Int) : Comparable<Cm> { override operator fun compareTo(other: Cm) = cmc(other); private fun cmc(o: Cm) = n - o.n; override fun toString() = tos(); private fun tos() = "c" }
private typealias Hd = Function1<Int, Unit>
private val hds: MutableMap<String, Hd> = mutableMapOf("a" to ::h1, "b" to { h2(it) })
private fun h1(i: Int) {}
private fun h2(i: Int) {}
fun main() {
  runBlocking(MyDisp() + Tag("a")) { yield(); raw(); low(); withContext(Tag("b")) { yield() }; launch { canc() }.join() }
  suspend { 3 }.startCoroutine(Cont()); suspend { raw() }.createCoroutine(Cont()).resume(Unit); suspend { raw() }.startCoroutine(Continuation(Interc()) { })
  var m = Mat(); m[0, 1] = 2; m[0, 1]; -m; m++; 3 in m; m..m; val m2 = m; m2 += 3; m2 { }; val (p, q) = m; for (i in m) { }; m == m2; setOf(m)
  val h = Hold(); h.a; h.a = "z"; h.o = 2; h.ve = 1; h.m; h.b; h.cu = 2; h.cu; cl; dsl { row { +"x"; "a" to2 "b" } }; tr(3); dflt(); fi.tw(1); val a = anon(); (a as Comparable<Int>).compareTo(1); (a as Runnable).run(); whenSubj("a"); whenSubj(1); whenSubj(2.0); el("a"); el(null); tc(); crossi { crossed() }.run(); "${mx(Cm(1), Cm(2))}"; hds.values.forEach { it(1) }
}
