package demo

import java.beans.PropertyChangeEvent
import java.beans.PropertyChangeListener
import java.beans.PropertyChangeSupport
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking

private class Task : Runnable { override fun run() { worked() }; private fun worked() {} }
private class Answer : Callable<Weight> { override fun call() = Weight(asked()); private fun asked() = 1 }
private class Weight(val n: Int) : Comparable<Weight> { override fun compareTo(other: Weight) = by(other); private fun by(o: Weight) = n - o.n }
private class ByLength : Comparator<String> { override fun compare(a: String, b: String) = lengths(a, b); private fun lengths(a: String, b: String) = a.length - b.length }
private class Numbers : Iterable<Int> { override fun iterator(): Iterator<Int> = Count() }
private class Count : Iterator<Int> { private var n = 0; override fun hasNext() = more(); private fun more() = n < 2; override fun next() = step(); private fun step() = n++ }
private class Listener : PropertyChangeListener { override fun propertyChange(e: PropertyChangeEvent) { heard() }; private fun heard() {} }
private class Handler : Thread.UncaughtExceptionHandler { override fun uncaughtException(t: Thread, e: Throwable) { handled() }; private fun handled() {} }
private class Scope : CoroutineScope { val job = Job(); override val coroutineContext: CoroutineContext get() = context(); private fun context() = Dispatchers.Default + job }
private class Adds : (Int) -> Int { override fun invoke(n: Int) = added(n); private fun added(n: Int) = n + 1 }
private class Worker : Thread() { override fun run() { ran() }; private fun ran() {} }
private data class Pair1(val first: Named, val second: Int)
private class Named(val s: String) { override fun toString() = named(); private fun named() = s; override fun hashCode() = hashed(); private fun hashed() = 1; override fun equals(other: Any?) = same(other); private fun same(o: Any?) = o is Named }
private val stored: Runnable = Task()

fun main() {
    Thread(stored).apply { start(); join() }
    val pool = Executors.newSingleThreadExecutor()
    val answer: Callable<Weight> = Answer()
    println(pool.submit(answer).get().n); pool.shutdown()
    println(listOf("bb", "a").sortedWith(ByLength())); println(listOf(2, 1).sortedBy { Weight(it) }); println(Numbers().joinToString())
    PropertyChangeSupport(1).apply { addPropertyChangeListener(Listener()); firePropertyChange("a", 1, 2) }
    val failing = Thread { error("x") }; failing.uncaughtExceptionHandler = Handler(); failing.start(); failing.join()
    runBlocking { Scope().launch { }.join() }
    println(listOf(1).map(Adds())); Worker().apply { start(); join() }
    println(setOf(Pair1(Named("a"), 1), Pair1(Named("a"), 1)).size); println(Pair1(Named("b"), 2))
    Given.go()
}
