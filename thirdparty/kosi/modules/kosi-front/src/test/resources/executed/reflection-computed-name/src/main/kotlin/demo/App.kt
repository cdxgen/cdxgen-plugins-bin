package demo

class Target { fun liveRef() = t() }

fun main(a: Array<String>) {
    val target: Any = Target()
    val name = "live" + (if (a.isEmpty()) "Ref" else a[0])
    java.beans.Statement(target, name, arrayOf()).execute()
}
