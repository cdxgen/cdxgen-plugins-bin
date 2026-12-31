package demo;
import java.util.function.*;
import java.util.*;
public class App {
  public static void main(String[] a) throws Exception {
    Supplier<Object> s = LiveMk::new; s.get().toString();
    List<Runnable> rs = new ArrayList<>(); rs.add(new RunX()::liveBound); rs.forEach(Runnable::run);
    Supplier<Rn> r = RnI::new; r.get().go();
    Function<Integer, Rn> f = RnArg::new; f.apply(1).go();
    BiFunction<OvA, Integer, Integer> bf = OvA::ov; bf.apply(new OvA(), 1); Function<OvA, Integer> g = OvA::ov; g.apply(new OvA());
    IntFunction<Integer> h = App::st; h.apply(1); Function<String, Integer> h2 = App::st; h2.apply("");
  }
  static int st(int i) { return liveSt1(); } static int st(String i) { return liveSt2(); } static int liveSt1() { return TKt.t(); } static int liveSt2() { return TKt.t(); }
}
class LiveMk { LiveMk() { liveCtor(); } static int liveCtor() { return TKt.t(); } }
class RunX { void liveBound() { TKt.t(); } }
interface Rn { int go(); }
class RnI implements Rn { public int go() { return liveRn(); } static int liveRn() { return TKt.t(); } }
class RnArg implements Rn { RnArg(int i) {} public int go() { return liveRnA(); } static int liveRnA() { return TKt.t(); } }
class OvA { int ov() { return liveOv0(); } int ov(int i) { return liveOv1(); } static int liveOv0() { return TKt.t(); } static int liveOv1() { return TKt.t(); } }
