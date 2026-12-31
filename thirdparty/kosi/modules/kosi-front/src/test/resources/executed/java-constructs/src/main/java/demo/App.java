package demo;
import java.util.*;
public class App { public static void main(String[] a) throws Exception { 
  Ext e = new Ext(); e.liveSuperCall(); Object[] os = { new Cmp(1), new Cmp(2) }; Arrays.sort(os); new Fin(); 
  Gb<String> g = new GbI(); g.on("a"); Outer.Nest n = new Outer.Nest(); n.liveNest(); Stat.X.toString(); int q = Stat2.n; Arr[] ar = new Arr[]{ new Arr() }; ar[0].liveArr();
  Abs ab = Abs.create(); ab.go(); Shape s = Shape.of(1); switch (s) { case Sq sq -> sq.livePat(); case Ci c -> c.livePat2(); } if (s instanceof Sq sq && sq.liveCond()) {} var v = new Vv(); v.liveVar(); 
  Runnable r = new Task(); r.run(); new Thread(new Task2()).start(); Optional.of(1).map(App::liveMapRef).ifPresent(x -> liveIfPresent()); int[] c = {0}; c[liveIdx()]++; do { } while (liveDo()); for (int i = liveFor(); i < 1 + liveFor2(); i += 1 + liveFor3()) {} synchronized (new Object()) { liveSync(); } Object t = liveTern() > 0 ? liveTern2() : null; label: { liveLab(); } try { throw new Ex(); } catch (Ex x) { x.liveEx(); } finally { liveFin(); } yieldIt(1);
  new App().<String>liveGeneric("a"); ((Greeter) new Greeter() { public String hi() { return "" + liveAnon(); } }).hi(); java.util.function.Supplier<java.util.function.Supplier<Integer>> ss = () -> () -> liveNestedLam(); ss.get().get(); new Bld().a().b().liveBld(); En.A.go(); DefI di = new DefI() {}; di.go(); Holder.INSTANCE.liveHold(); long l = Holder.count; }
  static int yieldIt(int i) { return switch (i) { case 1: yield liveYield(); default: yield 1; }; } static int liveYield() { return TKt.t(); }
  static int liveMapRef(int i) { return TKt.t(); } static void liveIfPresent() { TKt.t(); } static int liveIdx() { TKt.t(); return 0; } static boolean liveDo() { TKt.t(); return false; } static int liveFor() { return TKt.t(); } static int liveFor2() { return TKt.t(); } static int liveFor3() { return TKt.t(); } static void liveSync() { TKt.t(); } static int liveTern() { return TKt.t(); } static int liveTern2() { return TKt.t(); } static void liveLab() { TKt.t(); } static void liveFin() { TKt.t(); } static int liveAnon() { return TKt.t(); } static int liveNestedLam() { return TKt.t(); }
  <T> int liveGeneric(T t) { return TKt.t(); } }
class Ba { int liveSuperCall() { return TKt.t(); } protected int hook() { return liveBaseHook(); } private int liveBaseHook() { return TKt.t(); } }
class Ext extends Ba { int liveSuperCall() { return super.liveSuperCall() + super.hook(); } }
class Cmp implements Comparable<Cmp> { Cmp(int i) {} public int compareTo(Cmp o) { return liveCmp(); } private int liveCmp() { return TKt.t(); } }
class Fin { protected void finalize() { liveFinz(); } private void liveFinz() { TKt.t(); } }
interface Gb<T> { int on(T t); } class GbI implements Gb<String> { public int on(String s) { return liveGb(); } private int liveGb() { return TKt.t(); } }
class Outer { static class Nest { int liveNest() { return TKt.t(); } } }
class Stat { static Object X = liveStatF(); static Object liveStatF() { TKt.t(); return ""; } } class Stat2 extends StatB { } class StatB { static int n = liveStatB(); static int liveStatB() { return TKt.t(); } }
class Arr { int liveArr() { return TKt.t(); } }
abstract class Abs { static Abs create() { return new Abs() { int hook() { return liveAbsHook(); } }; } int go() { return hook(); } abstract int hook(); static int liveAbsHook() { return TKt.t(); } }
sealed interface Shape permits Sq, Ci { static Shape of(int i) { return i > 0 ? new Sq() : new Ci(); } } record Sq() implements Shape { Sq { } int livePat() { return TKt.t(); } boolean liveCond() { TKt.t(); return true; } } final class Ci implements Shape { int livePat2() { return TKt.t(); } }
class Vv { int liveVar() { return TKt.t(); } } class Task implements Runnable { public void run() { liveTask(); } private void liveTask() { TKt.t(); } } class Task2 extends Task { public void run() { super.run(); liveTask2(); } private void liveTask2() { TKt.t(); } }
class Ex extends Exception { int liveEx() { return TKt.t(); } } interface Greeter { String hi(); } class Bld { Bld a() { return this; } Bld b() { return this; } int liveBld() { return TKt.t(); } }
enum En { A; int go() { return liveEn(); } static int liveEn() { return TKt.t(); } } interface DefI { default int go() { return liveDefI(); } static int liveDefI() { return TKt.t(); } }
class Holder { static final Holder INSTANCE = new Holder(); static long count = 1; static { liveHoldSt(); } int liveHold() { return TKt.t(); } static void liveHoldSt() { TKt.t(); } }
