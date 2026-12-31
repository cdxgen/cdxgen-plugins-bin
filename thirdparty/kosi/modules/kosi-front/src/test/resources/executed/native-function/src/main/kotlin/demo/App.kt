package demo
internal object Nat { external fun run1(x: Int); private fun cbk() = cbkIn(); private fun cbkIn() = 1 }
fun main() { try { Nat.run1(1) } catch (e: UnsatisfiedLinkError) {} }
