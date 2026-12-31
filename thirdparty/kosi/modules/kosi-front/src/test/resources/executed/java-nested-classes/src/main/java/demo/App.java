package demo;
import java.util.*;
public class App {
  record P(int n) { public int n() { return special(); } static int special() { return 9; } }
  record Q(P p, String s) { public String s() { return sIn(); } private static String sIn() { return "s"; } }
  record Loop(int v) { public int v() { return vIn(); } private int vIn() { return 1; } }
  static class Base { static int CNT = cnt(); static int cnt() { return 1; } } static class Sub extends Base { static { never(); } static void never() {} }
  interface Consts { Object O = mkO(); static Object mkO() { return new Object(); } default void d() {} } static class HasC implements Consts {}
  static class Par { Par() { this(defP()); } Par(int i) { } static int defP() { return 1; } } static class Kid extends Par { int f = fin(); { blk(); } static int fin() { return 1; } static void blk() {} }
  static class Anon extends Par { Anon(int x) { super(x); } }
  enum E { A, B(eArg()); E() {} E(int i) {} static int eArg() { return 1; } static final Map<String, E> M = new HashMap<>(); static { for (E e : values()) M.put(e.name(), e); post(); } static void post() {} }
  static void loc() { record LR(int z) { LR { locC(); } static void locC() {} } enum LE { X { void q() { leq(); } }; void q() {} static void leq() {} } interface LI { default int k() { return lik(); } private int lik() { return 1; } } new LR(1); LE.X.q(); new LI() {}.k(); }
  static int yieldy(int k) { return switch (k) { case 1 -> { yone(); yield 2; } default -> { try { yield ydef(); } finally { yfin(); } } }; } static void yone() {} static int ydef() { return 1; } static void yfin() {}
  static class Vt { protected void tpl() { a(); } void a() {} } static class Vt2 extends Vt { void a() { vt2(); } void vt2() {} void b() { super.tpl(); Vt2.this.tpl(); } }
  static <T extends Vt & Runnable> void both(T t) { t.a(); t.run(); } static class Vr extends Vt2 implements Runnable { public void run() { vr(); } void vr() {} }
  static String conc(Tx t) { String s = "a"; s += t; return "" + s + t; } static class Tx { public String toString() { return tx(); } String tx() { return ""; } }
  static int[] arr() { return new int[]{arrE()}; } static int arrE() { return 1; } static long wid(Integer i) { int x = i; return x; } static Integer box() { return 1; }
  public static void main(String[] a) { Object o = new P(1); if (o instanceof P(int n)) System.out.println(n); Object q = new Q(new P(2), "k"); switch (q) { case Q(P(var i), var s) -> System.out.println(i + s); default -> {} } Object l = new Loop(3); if (l instanceof Loop(var z) && z > 0) hit(); int c = Sub.CNT; new HasC(); Object k = Consts.O; new Kid(); new Anon(1) { int g = gan(); int gan() { return 1; } }; E.valueOf("A"); loc(); yieldy(1); yieldy(2); new Vt2().b(); both(new Vr()); conc(new Tx()); arr(); wid(box()); }
  static void hit() {}
}
