package demo;
enum JE { A(live12()), B(live12b()) { int f() { return live12c(); } }; JE(int x) {} int f() { return 1; }
 static int live12() { return TKt.t(); } static int live12b() { return TKt.t(); } static int live12c() { return TKt.t(); }
 static void main() { for (JE e : JE2.pick()) e.f(); for (JF f : JF.values()) f.name(); JG.valueOf("A"); switch (JH.one()) { case A: } new java.util.EnumMap<JK, String>(JK.class); } }
class JE2 { static JE[] pick() { return JE.values(); } }
enum JF { A(live13()); JF(int x) {} static int live13() { return TKt.t(); } }
enum JG { A(live14()); JG(int x) {} static int live14() { return TKt.t(); } }
enum JH { A(live15()); JH(int x) {} static JH one() { return JH.A; } static int live15() { return TKt.t(); } }
enum JK { A(live16()); JK(int x) {} static int live16() { return TKt.t(); } }
