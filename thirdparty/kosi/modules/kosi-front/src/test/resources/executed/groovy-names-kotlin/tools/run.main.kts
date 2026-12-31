@file:Import("x.kt")
import demo.*
liveFromScript()
fun liveInScript() = 1
val z = liveInScript()
class LiveS { fun liveSc() = 1 }
LiveS().liveSc()
