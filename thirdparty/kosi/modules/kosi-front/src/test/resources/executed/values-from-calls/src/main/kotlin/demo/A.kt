package demo
interface Codec { fun decode(): Int; fun next(): Codec = this }
// v1: one branch known, other from a call
private class J1 : Codec { override fun decode() = 1 }
private class Y1 : Codec { override fun decode() = live1(); private fun live1() = t() }
private fun make1(): Codec = Y1()
private fun one(b: Boolean) { var c: Codec = J1(); if (b) c = make1(); c.decode() }
// v2 if-expression
private class J2 : Codec { override fun decode() = 1 }
private class Y2 : Codec { override fun decode() = live2(); private fun live2() = t() }
private fun make2(): Codec = Y2()
private fun two(b: Boolean) { val c = if (b) make2() else J2(); c.decode() }
// v3 elvis
private class J3 : Codec { override fun decode() = 1 }
private class Y3 : Codec { override fun decode() = live3(); private fun live3() = t() }
private fun make3(): Codec? = Y3()
private fun three() { val c = make3() ?: J3(); c.decode() }
// v4 result of a call on a known receiver
private class J4 : Codec { override fun decode() = 1; override fun next(): Codec = Y4() }
private class Y4 : Codec { override fun decode() = live4(); private fun live4() = t() }
private fun four() { val c = J4().next(); c.decode() }
private fun fourb() { val c: Codec = J4b(); c.next().decode() }
private class J4b : Codec { override fun decode() = 1; override fun next(): Codec = Y4b() }
private class Y4b : Codec { override fun decode() = live4b(); private fun live4b() = t() }
// v5 inherited method with sub-overrider
interface Dec { fun run5(): Int }
private open class B5 : Dec { override fun run5() = live5(); private fun live5() = t() }
private open class C5 : B5()
private class D5 : C5() { override fun run5() = 2 }
private fun five() { D5().run5(); val c: Dec = C5(); c.run5() }
// v6 abstract base with no initializer
interface Dec6 { fun run6(): Int }
private abstract class B6 : Dec6 { override fun run6() = live6(); private fun live6() = t() }
private class C6 : B6()
private fun six() { val c: Dec6 = C6(); c.run6() }
// v7 interface default override
interface Dec7 { fun run7(): Int }
private interface M7 : Dec7 { override fun run7() = live7(); private fun live7() = t() }
private class C7 : M7
private fun seven() { val c: Dec7 = C7(); c.run7() }
// v8 captured var
private class J8 : Codec { override fun decode() = 1 }
private class Y8 : Codec { override fun decode() = live8(); private fun live8() = t() }
private fun eight() { var c: Codec = J8(); listOf(1).forEach { c = Y8() }; c.decode() }
// v9 when/try
private class J9 : Codec { override fun decode() = 1 }
private class Y9 : Codec { override fun decode() = live9(); private fun live9() = t() }
private fun make9(): Codec = Y9()
private fun nine() { val c = try { make9() } catch (e: Exception) { J9() }; c.decode() }
// v10 loop
private class J10 : Codec { override fun decode() = 1; override fun next(): Codec = Y10() }
private class Y10 : Codec { override fun decode() = live10(); private fun live10() = t() }
private fun ten() { var c: Codec = J10(); for (i in 0..1) { c.decode(); c = c.next() } }
// v11 builder/decorator same type
private class J11 : Codec { override fun decode() = 1 }
private class W11(val c: Codec) : Codec { override fun decode() = live11(); private fun live11() = t() }
private fun Codec.wrap11(): Codec = W11(this)
private fun eleven() { J11().wrap11().decode() }
// v12 let/run/also/apply
private class J12 : Codec { override fun decode() = 1 }
private class Y12 : Codec { override fun decode() = live12(); private fun live12() = t() }
private fun twelve() { J12().let { Y12() as Codec }.decode() }
private class Y12b : Codec { override fun decode() = live12b(); private fun live12b() = t() }
private fun twelveb() { with(J12()) { if (decode() == 1) Y12b() else this }.decode() }
fun main() { one(true); two(true); three(); four(); fourb(); five(); six(); seven(); eight(); nine(); ten(); eleven(); twelve(); twelveb() }
