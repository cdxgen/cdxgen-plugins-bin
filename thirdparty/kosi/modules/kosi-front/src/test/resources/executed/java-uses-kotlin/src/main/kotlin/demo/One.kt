@file:JvmName("Shared") @file:JvmMultifileClass
package demo

fun one() = fromOne()
private fun fromOne() = 1
var state = begun(); get() = field + read(); set(value) { field = value; wrote() }
private fun begun() = 1
private fun read() = 0
private fun wrote() {}
val String.shape get() = shaped()
private fun shaped() = "s"
