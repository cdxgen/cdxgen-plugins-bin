package demo;
interface JI1 { int decode(); }
class JJ1 implements JI1 { public int decode() { return 1; } }
class JY1 implements JI1 { public int decode() { return liveJ1(); } private int liveJ1() { return TKt.t(); } }
interface JI2 { int decode(); JI2 next(); }
class JJ2 implements JI2 { public int decode() { return 1; } public JI2 next() { return new JY2(); } }
class JY2 implements JI2 { public int decode() { return liveJ2(); } public JI2 next() { return this; } private int liveJ2() { return TKt.t(); } }
class J { static JI1 mk() { return new JY1(); }
 static void main() { JI1 c = new JJ1(); if (System.nanoTime() > 0) c = mk(); c.decode(); JI2 d = new JJ2().next(); d.decode(); } }
