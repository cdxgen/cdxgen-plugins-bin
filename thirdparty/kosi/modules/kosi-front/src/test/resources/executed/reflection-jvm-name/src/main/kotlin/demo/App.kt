package demo
@JvmName("ren") internal fun liveRen() = t()
fun main() { Class.forName("demo.AppKt").getDeclaredMethod("ren").invoke(null) }
