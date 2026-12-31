package demo
open class Rep { open fun find(i: Int) = cf(i); private fun cf(i: Int) = i }
interface Sto { fun save(s: String) = ds(s); private fun ds(s: String) {} }
internal fun conv(s: String) = cv(s)
private fun cv(s: String) = s
fun entry(s: String) = conv(s)
fun callRep(r: Rep, s: Sto) { r.find(1); s.save("a") }
