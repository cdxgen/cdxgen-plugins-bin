package samples.extensions

import samples.core.Mapper

/** A library that a project can use without naming the type of the other one. */
fun newMapper(): Mapper = Mapper("sample")

fun Mapper.readAll(text: String): String = name + text

val Mapper.size: Int get() = name.length

fun String.own(): String = this
