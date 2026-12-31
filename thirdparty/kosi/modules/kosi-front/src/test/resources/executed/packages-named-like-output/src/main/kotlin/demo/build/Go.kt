package demo.build
fun go() = demo.liveFromBuild() + demo.target.JT.go() + liveInBuild()
private fun liveInBuild() = demo.t()
