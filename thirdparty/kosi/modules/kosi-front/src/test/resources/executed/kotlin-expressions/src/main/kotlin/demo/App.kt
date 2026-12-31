package demo
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.channels.*
private fun live1() = t()
private suspend fun live2() = t()
private fun live3() = t()
private fun live4() = t()
private fun live5() = t()
private fun live6() = t()
private fun live7() = t()
private fun live8() = t()
private fun live9() = t()
private fun live10() = t()
private fun live11() = t()
private fun live12() = t()
private fun live13() = t()
private fun live14() = t()
private fun live15() = t()
private suspend fun live16(x: Int) = t()
private fun live17() = t()
private fun live18() = t()
private fun live19() = t()
private fun live20() = t()
private fun live21() = t()
private fun live22() = t()
private fun live23() = t()
private fun live24() = t()
private fun live25() = t()
private fun live26() = t()
private fun live27() = t()
private fun live28(a: Any?) = t()
private fun live29() = t()
private interface Repo { suspend fun load(): Int; fun stream(): Flow<Int> }
private class RepoI : Repo { override suspend fun load() = withContext(Dispatchers.IO) { live12() }; override fun stream() = flow { emit(live13()) } }
private abstract class Vm { protected open fun onInit() {}; fun start() { onInit() } }
private class VmI : Vm() { override fun onInit() { live20() } }
private val handler = CoroutineExceptionHandler { _, _ -> live14() }
private class Lz { val z by lazy { live15() }; val lam: (Int) -> Int = { live17() }; val anon = fun(): Int = live18(); }
private class Dsl { var act: () -> Unit = {}; fun on(b: () -> Unit) { act = b } }
private fun dsl(b: Dsl.() -> Unit) = Dsl().apply(b)
private val String.liveLen: Int get() = live21()
private object Reg { private val m = HashMap<String, (Any?) -> Int>(); init { m["a"] = ::live28; m.put("b") { live29() } }; fun run() = m.values.forEach { it(null) } }
private fun interface Vis { fun visit(): Int; fun twice() = visit() + visit() }
private class Tree(vararg val c: Tree) { fun walk(v: (Tree) -> Unit) { v(this); c.forEach { it.walk(v) } } }
private open class Cl : AutoCloseable { override fun close() { live24() } }
fun main() {
  runBlocking { launch(handler) { live1() }.join(); async { live2() }.await(); flow { emit(live3()) }.map { live4() }.onEach { live16(it) }.collect { live5() }
    val c = Channel<Int>(1); produce { send(live6()) }.receive(); supervisorScope { live7() }; withTimeout(1000) { live8() }; RepoI().load(); RepoI().stream().toList()
    GlobalScope.launch(handler) { error("x") }.join(); callbackFlow { trySend(live9()); close(); awaitClose { live10() } }.toList(); actorLike { live11() } }
  VmI().start(); val l = Lz(); l.z; l.lam(1); l.anon(); dsl { on { live19() } }.act(); "a".liveLen; Reg.run(); Vis { live22() }.twice(); Tree(Tree()).walk { live23() }; Cl().use { }
  Runtime.getRuntime().addShutdownHook(Thread { live25() }); Thread.setDefaultUncaughtExceptionHandler { _, _ -> live26() }; object : Thread() { override fun run() { live27() } }.start(); Thread { error("q") }.start()
}
private suspend fun actorLike(b: suspend () -> Unit) = coroutineScope { b() }
