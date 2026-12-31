package demo
fun third() = helper() + v
private fun helper() = liveC()
private fun liveC() = t()
private val v = liveCv()
private fun liveCv() = t()
