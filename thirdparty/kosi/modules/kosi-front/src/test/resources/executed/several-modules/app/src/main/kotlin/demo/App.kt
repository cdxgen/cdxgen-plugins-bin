package demo
internal class ARep : Rep() { override fun find(i: Int) = af(i); private fun af(i: Int) = super.find(i) }
internal class ASto : Sto { override fun save(s: String) { asv() }; private fun asv() {} }
internal fun conv(i: Int) = ci(i)
private fun ci(i: Int) = i
fun main() { callRep(ARep(), ASto()); callRep(Rep(), object : Sto {}); entry("a"); conv(1); help2() }
