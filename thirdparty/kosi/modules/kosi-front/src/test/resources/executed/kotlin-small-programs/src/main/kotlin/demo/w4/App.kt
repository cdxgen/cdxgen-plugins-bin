package demo.w4
interface Repo4 { fun all(): List<String>; fun first4() = pick4(all()) }
fun pick4(l: List<String>) = l.first()
object Mem4 : Repo4 { override fun all() = listOf("a") }
class Srv4(private val r: Repo4) { fun serve() = r.first4() }
fun main() { Srv4(Mem4).serve(); Mem4.first4() }
