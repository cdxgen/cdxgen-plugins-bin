package demo

import java.io.*
import java.util.*
import java.util.concurrent.*
import java.util.function.*

private class Worker : Thread() { override fun run() { worked() }; private fun worked() {} }
private class Small : AbstractList<Int>() { override val size get() = counted(); private fun counted() = 2; override fun get(index: Int) = item(index); private fun item(i: Int) = i }
private class Cache : LinkedHashMap<Int, Int>() { override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Int, Int>?) = full(); private fun full() = size > 1 }
private class Zeros : InputStream() { private var n = 0; override fun read() = step(); private fun step() = if (n++ < 3) 65 else -1 }
private class Up(out: Writer) : FilterWriter(out) { override fun write(cbuf: CharArray, off: Int, len: Int) { passed(); super.write(cbuf, off, len) }; private fun passed() {} }
private class Failure(private val why: String) : Exception() { override val message get() = told(); private fun told() = why; override fun fillInStackTrace(): Throwable = quick(); private fun quick() = this }
private class Name(val s: String) : Comparable<Name> { override fun compareTo(other: Name) = by(other); private fun by(o: Name) = s.compareTo(o.s); override fun toString() = shown(); private fun shown() = s; override fun hashCode() = 1; override fun equals(other: Any?) = matched(other); private fun matched(o: Any?) = o is Name && o.s == s }
private class Saved(@Transient var n: Int) : Serializable { private fun writeObject(out: ObjectOutputStream) { wrote(out) }; private fun wrote(out: ObjectOutputStream) { out.writeInt(n) }; private fun readObject(input: ObjectInputStream) { n = readIt(input) }; private fun readIt(input: ObjectInputStream) = input.readInt() }
private class Swapped : Serializable { private fun writeReplace(): Any = replacement(); private fun replacement() = "other" }
private class Outside : Externalizable { override fun writeExternal(out: ObjectOutput) { put(out) }; private fun put(out: ObjectOutput) { out.writeInt(1) }; override fun readExternal(input: ObjectInput) { take(input) }; private fun take(input: ObjectInput) { input.readInt() } }
private class Text(private val s: String) : CharSequence { override val length get() = measured(); private fun measured() = s.length; override fun get(index: Int) = letter(index); private fun letter(i: Int) = s[i]; override fun subSequence(startIndex: Int, endIndex: Int) = s.subSequence(startIndex, endIndex); override fun toString() = s }
private class Tick : TimerTask() { override fun run() { ticked() }; private fun ticked() { latch.countDown() } }
private val latch = CountDownLatch(1)
private class Sum(private val n: Int) : RecursiveTask<Int>() { override fun compute(): Int = if (n < 2) base() else Sum(n - 1).fork().join() + n; private fun base() = 1 }
private class Fmt : java.text.Format() { override fun format(o: Any?, b: StringBuffer, p: java.text.FieldPosition) = b.append(formatted(o)); private fun formatted(o: Any?) = "<$o>"; override fun parseObject(s: String?, p: java.text.ParsePosition?) = null }
private class Log : java.util.logging.Handler() { override fun publish(r: java.util.logging.LogRecord) { published(r) }; private fun published(r: java.util.logging.LogRecord) {}; override fun flush() {}; override fun close() { shut() }; private fun shut() {} }
private object Order : Comparator<String> { override fun compare(a: String, b: String) = length(a) - length(b); private fun length(s: String) = s.length }

fun main() {
    Worker().apply { start(); join() }
    println(Small().toString() + Small().contains(1)); Cache().apply { put(1, 1); put(2, 2); println(size) }
    println(String(Zeros().readAllBytes())); println(StringWriter().also { Up(it).write("abc") })
    try { throw Failure("why") } catch (e: Exception) { println(StringWriter().also { e.printStackTrace(PrintWriter(it)) }.toString().length) }
    println(TreeSet(listOf(Name("b"), Name("a")))); println(setOf(Name("a"), Name("a")).size); println(listOf("bbb", "a").sortedWith(Order))
    println(copy(Saved(4)).n); println(copy(Swapped() as Any)); copy(Outside2())
    println(StringBuilder().append(Text("text"))); println(Regex("t").findAll(Text("text")).count())
    Timer(true).schedule(Tick(), 1); latch.await(); println(ForkJoinPool.commonPool().invoke(Sum(3))); println(Fmt().format(1))
    java.util.logging.Logger.getAnonymousLogger().apply { useParentHandlers = false; addHandler(Log()); info("x") }
    val pool = Executors.newSingleThreadExecutor { r -> Thread(r).also { threadMade() } }
    println(pool.submit(Callable { called() }).get()); pool.execute { executed() }; pool.shutdown(); pool.awaitTermination(1, TimeUnit.SECONDS)
    println(Optional.of(1).map(Function { mapped(it) }).orElseGet(Supplier { supplied() })); println(ThreadLocal.withInitial { perThread() }.get())
    println(ConcurrentHashMap<Int, Int>().computeIfAbsent(1) { absent(it) }); println(CompletableFuture.supplyAsync { async() }.thenApply(::then).get())
    println(java.util.stream.IntStream.range(0, 2).map(::doubled).sum()); Runtime.getRuntime().addShutdownHook(Thread { atExit() })
    Thread { throw IllegalStateException() }.apply { setUncaughtExceptionHandler { _, _ -> uncaught() }; start(); join() }
    println(java.lang.reflect.Proxy.newProxyInstance(Runnable::class.java.classLoader, arrayOf<Class<*>>(Runnable::class.java)) { _, m, _ -> if (m.name == "toString") proxied() else null })
}
class Outside2 : Externalizable { override fun writeExternal(out: ObjectOutput) { put2(out) }; private fun put2(out: ObjectOutput) { out.writeInt(1) }; override fun readExternal(input: ObjectInput) { take2(input) }; private fun take2(input: ObjectInput) { input.readInt() } }
@Suppress("UNCHECKED_CAST") private fun <T> copy(o: T): T = ByteArrayOutputStream().also { ObjectOutputStream(it).writeObject(o) }.toByteArray().let { ObjectInputStream(ByteArrayInputStream(it)).readObject() as T }
private fun threadMade() {}
private fun called() = 1
private fun executed() {}
private fun mapped(n: Int) = n + 1
private fun supplied() = 0
private fun perThread() = 3
private fun absent(n: Int) = n
private fun async() = 1
private fun then(n: Int) = n + 1
private fun doubled(n: Int) = n * 2
private fun atExit() {}
private fun uncaught() {}
private fun proxied() = "proxy"
