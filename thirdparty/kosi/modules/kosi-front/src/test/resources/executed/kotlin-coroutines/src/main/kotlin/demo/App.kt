package demo

import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.produce
import kotlinx.coroutines.flow.*

private suspend fun fetch(n: Int): Int { delay(1); return parse(n) }
private fun parse(n: Int) = n + 1
private fun numbers(): Flow<Int> = flow { emit(start()); emitAll(more()) }
private fun start() = 1
private fun more() = flowOf(2, 3).map { grown(it) }.filter { kept(it) }.onEach { seen(it) }.catch { failed() }.onCompletion { done() }
private fun grown(n: Int) = n + 1
private suspend fun kept(n: Int) = n > 1
private fun seen(n: Int) {}
private suspend fun failed() {}
private fun done() {}
private class Worker : CoroutineScope { override val coroutineContext get() = context(); private fun context() = Job() + Dispatchers.Default; fun go() = async { inside() }; private suspend fun inside() = withContext(Dispatchers.IO) { blocking() }; private fun blocking() = 5 }
private interface Repo { suspend fun load(): String }
private class Net : Repo { override suspend fun load(): String { yield(); return body() }; private fun body() = "net" }
private fun words() = sequence { yield(word()); yieldAll(listOf("b")) }
private fun word() = "a"
private suspend fun retry(times: Int, block: suspend (Int) -> String): String { repeat(times) { try { return block(it) } catch (e: IllegalStateException) { note(e) } }; return gaveUp() }
private fun note(e: Exception) {}
private fun gaveUp() = "none"
private fun attempt(n: Int): String { check(n > 0) { why() }; return "ok" }
private fun why() = "first"
@OptIn(ExperimentalCoroutinesApi::class) private fun CoroutineScope.source() = produce { send(item()) }
private fun item() = 8

fun main() = runBlocking {
    println(fetch(1)); println(numbers().toList())
    println(Worker().go().await()); val repo: Repo = Net(); println(repo.load())
    println(words().toList()); println(retry(3) { attempt(it) }); println(retry(1) { attempt(0) })
    val handler = CoroutineExceptionHandler { _, e -> handled(e) }
    CoroutineScope(SupervisorJob() + handler).launch { error("x") }.join()
    val channel = Channel<Int>(1); launch { channel.send(sent()); channel.close() }; for (x in channel) received(x)
    println(source().receive()); println(withTimeoutOrNull(5) { slow() })
    val state = MutableStateFlow(0); val job = launch { state.first { it == 1 }; observed() }; state.value = 1; job.join()
    listOf(1, 2).asFlow().collect { collected(it) }
    println(coroutineScope { val a = async(start = CoroutineStart.LAZY) { lazily() }; a.await() })
}
private fun handled(e: Throwable) {}
private fun sent() = 1
private fun received(n: Int) {}
private suspend fun slow(): Int { delay(1000); return 1 }
private fun observed() {}
private fun collected(n: Int) {}
private fun lazily() = 4
