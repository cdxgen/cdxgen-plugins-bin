package demo
import demo.build.go
fun main() { go() }
internal fun liveFromBuild() = t()
@JvmName("nm") internal fun liveFromJavaBuild() = t()
