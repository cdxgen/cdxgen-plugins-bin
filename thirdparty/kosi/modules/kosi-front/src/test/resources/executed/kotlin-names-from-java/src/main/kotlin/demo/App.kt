package demo
fun main() { J().go() }
internal fun liveFacade() = t()
internal class Kt { internal fun liveMangled() = t(); companion object { @JvmStatic internal fun liveJs() = t(); @JvmStatic fun liveJs2() = t() }; @JvmName("other") fun liveNamedMember() = t() }
internal interface Df { fun liveDefault() = t() }
internal class DfI : Df
@JvmName("strings") internal fun liveOverl(a: List<String>) = t()
internal object Ob2 { @JvmStatic fun liveObS() = t() }
internal val livePv get() = t()
