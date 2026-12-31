package demo
internal enum class Kind(val run: () -> Int) { ONE({ liveEntry() }) }
private fun liveEntry() = t()
internal enum class Bod { ONE { override fun q() = liveBody() }; abstract fun q(): Int; fun all() = q() }
private fun liveBody() = t()
fun main() { Kind.entries.forEach { it.run() }; Bod.ONE.all() }
