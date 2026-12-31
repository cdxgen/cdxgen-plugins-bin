package demo;
import java.util.function.*;
import kotlin.Unit;
public class App {
  static class JConv implements Conv { public int getSize() { return js(); } int js() { return 1; } public String get(int i) { return jg(); } String jg() { return ""; } public String getProp() { return jp(); } String jp() { return ""; } public void setProp(String s) { jsp(s); } void jsp(String s) {} }
  static String look(Conv c) { c.setProp("a"); return c.get(0) + c.getSize() + c.getProp() + c.plus(c).getSize() + c.getExt("a"); }
  static class F implements Function<Object, String> { public String apply(Object o) { return fa(); } String fa() { return ""; } }
  static class F1 implements kotlin.jvm.functions.Function1<Integer, String> { public String invoke(Integer i) { return fi(); } String fi() { return ""; } }
  static class Ct implements kotlin.coroutines.Continuation<Integer> { public kotlin.coroutines.CoroutineContext getContext() { return cx(); } kotlin.coroutines.CoroutineContext cx() { return kotlin.coroutines.EmptyCoroutineContext.INSTANCE; } public void resumeWith(Object o) { rw(); } void rw() {} }
  public static void main(String[] a) {
    look(new ConvImpl()); look(new JConv()); Sing.fld.work(); Sing.setSt(3); Sing.getSt(); Sing.INSTANCE.inst(); Worker2.mk().work(); int z = Worker2.Z; Worker2.late = "a";
    new Defs().many(1); new Defs(1).many(1, 2); K2Kt.fancy(); K2Kt.onStr("a"); new HasIdImpl(); K2Kt.multiAPub(1); new Dt(1, "a").copy(2, "b").equals(new Dt(1, "c")); new Dt(1, "").toString();
    K2Kt.higher(new F1()); K2Kt.higher(i -> lam(i)); K2Kt.higher(App::lam2); K2Kt.retLambda().invoke(3); Res.Ok.INSTANCE.okk(); new Res.Bad("m").bad(); for (En e : En.values()) e.go(); K2Kt.gen("a", new F()); K2Kt.susp(1, new Ct()); new Ct().resumeWith(1); new Ct().getContext();
    BiFunction<Conv, Integer, String> bf = Conv::get; bf.apply(new JConv(), 1); Supplier<Defs> sd = Defs::new; sd.get(); IntFunction<Defs> si = Defs::new; si.apply(1); Function<String, String> es = K2Kt::onStr; es.apply("q"); Runnable r = Sing.INSTANCE::inst; r.run();
  }
  static String lam(int i) { return ""; } static String lam2(int i) { return ""; }
}
