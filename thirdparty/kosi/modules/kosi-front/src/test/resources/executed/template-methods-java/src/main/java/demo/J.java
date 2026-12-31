package demo;
abstract class JT { int go() { return hook(); } abstract int hook(); }
class JTI extends JT { int hook() { return live6(); } private int live6() { return TKt.t(); } }
class J { static void main() { new JTI().go(); new JT() { int hook() { return live7(); } }.go(); } static int live7() { return TKt.t(); } }
