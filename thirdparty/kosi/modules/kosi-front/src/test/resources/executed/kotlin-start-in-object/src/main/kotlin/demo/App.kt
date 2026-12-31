package demo

internal object App { @JvmStatic fun main(args: Array<String>) { println(started()); Nested.go() }; private fun started() = "object" ; private object Nested { init { created() }; private fun created() {}; fun go() {} } }
internal class Other { companion object { private val ready = prepared(); private fun prepared() = 1; @JvmStatic fun main(args: Array<String>) { Other().run() } }; private fun run() { println(ran()) }; private fun ran() = "companion" }
