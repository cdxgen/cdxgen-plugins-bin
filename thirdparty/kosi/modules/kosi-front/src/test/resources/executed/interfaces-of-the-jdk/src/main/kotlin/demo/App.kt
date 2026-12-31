package demo
internal open class KTask : Runnable { override fun run() {} }
internal class KTask2 : KTask() { override fun run() { live1() } }
private fun live1() = t()
internal abstract class KBase : Comparable<KBase> { override fun compareTo(other: KBase) = 0; override fun toString() = "a" }
internal class KSub : KBase() { override fun compareTo(other: KBase) = live2() ; override fun toString() = "" + live3() }
private fun live2() = t()
private fun live3() = t()
internal interface Job : Runnable
internal class JobI : Job { override fun run() { live4() } }
private fun live4() = t()
internal interface Job2 : Runnable { fun x() = 1; override fun run() }
internal class JobI2 : Job2 { override fun run() { live5() } }
private fun live5() = t()
internal interface Named { override fun toString(): String }
internal class NamedI : Named { override fun toString(): String = "" + live6() }
private fun live6() = t()
internal abstract class Plain { open fun run() { live7() } }
internal class Mixed : Plain(), Runnable
private fun live7() = t()
fun main() { Thread(KTask2()).apply { start(); join() }; listOf<KBase>(KSub(), KSub()).sorted().toString(); Thread(JobI()).apply { start(); join() }; Thread(JobI2()).apply { start(); join() }; listOf(NamedI()).toString(); Thread(Mixed()).apply { start(); join() }; J.go() }
