package demo;
class JB { public int go() { return live4(); } private int live4() { return TKt.t(); } }
interface JI { int go(); }
class JC extends JB implements JI {}
class J { static void main() { JI i = new JC(); i.go(); } }
