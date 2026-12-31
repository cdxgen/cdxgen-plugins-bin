package demo
import java.beans.Introspector
class Tgt { fun liveM() { t() } }
fun main() { val o: Any = Tgt(); Introspector.getBeanInfo(o.javaClass, Any::class.java).methodDescriptors.forEach { it.method.invoke(o) } }
