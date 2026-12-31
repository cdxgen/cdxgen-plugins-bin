package demo.sub.deeper

internal fun String.extended() = this + hidden
private val hidden = loaded()
private fun loaded() = "h"
