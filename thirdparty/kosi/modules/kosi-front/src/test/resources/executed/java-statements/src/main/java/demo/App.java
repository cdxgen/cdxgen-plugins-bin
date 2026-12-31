package demo;
import java.util.*;
public class App {
  static final class Later { static { ldC(); } static void ldC() {} static void boot() { btC(); } static void btC() {} }
  public static class Msgs extends ListResourceBundle { public Msgs() {} protected Object[][] getContents() { return cont(); } private Object[][] cont() { return new Object[][]{{"a", mk()}}; } static Object mk() { return "b"; } }
  static class Ev extends EventObject { Ev(Object s) { super(s); } } interface EvL extends EventListener { void on(Ev e); }
  static class Src { final List<EvL> ls = new ArrayList<>(); void fire() { for (EvL l : ls) l.on(new Ev(this)); } }
  static class Impl2 implements EvL { public void on(Ev e) { onC(); } void onC() {} }
  static class Hook extends Thread { public void run() { hk(); } void hk() {} }
  static class Cln implements Cloneable { public Cln clone() { return cl(); } Cln cl() { return this; } }
  static ThreadLocal<Integer> TL = ThreadLocal.withInitial(App::tli); static int tli() { return 1; }
  public static void main(String[] a) throws Exception {
    Class.forName("demo." + "App$Later"); ResourceBundle.getBundle("demo.App$Msgs").getString("a"); Src s = new Src(); s.ls.add(new Impl2()); s.fire(); Runtime.getRuntime().addShutdownHook(new Hook()); new Cln().clone(); TL.get();
    Collections.sort(new ArrayList<>(List.of(new Cmp(1), new Cmp(0)))); Thread.setDefaultUncaughtExceptionHandler((t, e) -> unc()); Thread t = new Thread(() -> { throw new Er(); }); t.start(); t.join();
    Timer tm = new Timer(true); var l = new java.util.concurrent.CountDownLatch(1); tm.schedule(new TimerTask() { public void run() { tick(); l.countDown(); } }, 1); l.await(); Object o = new Object() { int f() { return ff(); } int ff() { return 1; } }.f();
    PriorityQueue<int[]> pq = new PriorityQueue<>((x, y) -> cmpA(x, y)); pq.add(new int[]{1}); pq.add(new int[]{0}); Map<Key, String> m = new HashMap<>(); m.put(new Key(1), ""); m.get(new Key(1)); var it = new Object[]{ini()}; Optional.empty().orElseGet(App::other); for (Dir d : Dir.values()) switch (d) { case N: d.turn(); break; default: d.opp().turn(); }
    char c = 'a'; c += inc(); long q = 1L << sh(); boolean b = f1() && f2() | f3(); int n = b ? 1 : 0; int[] ar = {1}; ar[ix()]++; new App().new Inn(){ void z() { zz(); } void zz() {} }.z(); Iface.st(); ((Runnable & java.io.Serializable) App::serl).run(); throwing(); lab: for (;;) { for (;;) break lab; }
  }
  static void unc() {} static void tick() {} static int cmpA(int[] a, int[] b) { return 0; } static Object ini() { return 1; } static Object other() { return 1; } static int inc() { return 1; } static int sh() { return 1; } static boolean f1() { return true; } static boolean f2() { return true; } static boolean f3() { return true; } static int ix() { return 0; } static void serl() {}
  class Inn { Inn() { innC(); } void innC() {} void z() {} } interface Iface { static void st() { stt(); } private static void stt() {} }
  static void throwing() { try { try { throw new Er(); } finally { finI(); } } catch (Er | IllegalStateException e) { ctch(); } } static void finI() {} static void ctch() {}
  static class Er extends RuntimeException { Er() { super(msg()); } static String msg() { return "e"; } }
  record Cmp(int n) implements Comparable<Cmp> { public int compareTo(Cmp o) { return ccc(); } int ccc() { return 0; } }
  record Key(int k) { @Override public int hashCode() { return hc(); } int hc() { return 1; } @Override public boolean equals(Object o) { return eqs(); } boolean eqs() { return true; } }
  enum Dir { N { Dir opp() { return S; } }, S { Dir opp() { return nn(); } Dir nn() { return N; } }; abstract Dir opp(); void turn() { trn(); } private void trn() {} }
}
