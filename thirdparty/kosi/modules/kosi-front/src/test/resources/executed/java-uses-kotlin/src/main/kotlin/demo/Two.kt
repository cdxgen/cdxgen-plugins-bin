@file:JvmName("Shared") @file:JvmMultifileClass
package demo

fun two(vararg n: Int, f: (Int) -> Int) = n.sumOf { f(it) } + fromTwo()
private fun fromTwo() = 2
fun <T : Comparable<T>> top(l: List<T>): T = picked(l)
private fun <T : Comparable<T>> picked(l: List<T>) = l.max()
suspend fun waiting(): String = waited()
private fun waited() = "w"
