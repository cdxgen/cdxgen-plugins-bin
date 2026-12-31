package demo
import java.io.*
internal class Ser : Serializable { private fun readResolve(): Any { live1(); return this }; private fun readObject(i: ObjectInputStream) { i.defaultReadObject(); live2() } ; @Transient private val x = live3() }
private fun live1() = t()
private fun live2() = t()
private fun live3() = t()
internal class Ext : Externalizable { override fun readExternal(i: ObjectInput) { live4() }; override fun writeExternal(o: ObjectOutput) {} }
private fun live4() = t()
internal class Prx : java.lang.reflect.InvocationHandler { override fun invoke(p: Any, m: java.lang.reflect.Method, a: Array<Any?>?): Any? { live5(); return null } }
private fun live5() = t()
internal class Cln : Cloneable { public override fun clone(): Any { live6(); return super.clone() } }
private fun live6() = t()
internal class PubA { fun v() = live7() }
internal fun mkA() = PubA()
private fun live7() = t()
internal class Unused { fun v() = dead8(); private fun dead8() = t() }
internal interface LocalI { fun z(): Int }
private fun live9() = t()
private fun live10() = t()
private fun live11() = t()
private val cond = System.getenv("x") == null
internal fun outer(): Int { class L : LocalI { override fun z() = live9() }; val l: LocalI = L(); return l.z() }
internal fun fnRet(): () -> Int = { live10() }
internal fun fnRef(): () -> Int = if (cond) ::live11 else { { 1 } }
private fun live12() = t()
private fun live13(x: Int) = t()
private fun live14() = t()
private fun live15() = t()
private fun live16() = t()
internal class Vis2 { private val hs = mutableListOf<() -> Unit>(); operator fun plusAssign(h: () -> Unit) { hs.add(h) }; fun fire() = hs.forEach { it() } }
internal annotation class Marker
internal class Cx(b: Cx.() -> Unit) { init { b() }; fun live17() = t() }
fun main() {
  ObjectInputStream(ByteArrayInputStream(ByteArrayOutputStream().also { ObjectOutputStream(it).writeObject(Ser()) }.toByteArray())).readObject(); 
  (java.lang.reflect.Proxy.newProxyInstance(Marker::class.java.classLoader, arrayOf(Runnable::class.java), Prx()) as Runnable).run(); Cln().clone(); mkA().v(); outer(); fnRet()(); fnRef()()
  val v = Vis2(); v += { live12() }; v.fire(); listOf(1).mapTo(ArrayList(), ::live13); val z = arrayOf({ live14() }); z[0](); (if (cond) { { live15() } } else ::live15)(); java.util.concurrent.Callable { live16() }.call(); Cx { live17() }
  java.util.Timer(true).schedule(object : java.util.TimerTask() { override fun run() { live18() } }, 1); Thread.sleep(50)
}
private fun live18() = t()
