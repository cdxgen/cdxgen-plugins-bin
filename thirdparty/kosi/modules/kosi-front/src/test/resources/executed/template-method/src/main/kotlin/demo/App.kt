package demo
private abstract class Report { fun print() = body(); protected abstract fun body(): Int }
private class Pdf : Report() { override fun body() = liveBody() }
private fun liveBody() = t()
fun main() { Pdf().print() }
