package demo;
import java.util.function.*;
public class Main {
  public static void main(String[] a) throws Exception {
    Util.liveTop(); Util.renamed(); Util.liveInternalTop(); Util.liveOver(1); Kls.liveStatic(); Kls.Companion.liveComp(); int f = Kls.fld;
    Kls k = new Kls(); k.setProp(2); k.getProp(); k.isOk(); k.otherName(); k.liveInt$main(); k.ren2();
    Ob.INSTANCE.liveObj(); Ob.liveObjS(); Util.setTopProp(1); Util.getTopProp(); Util.fetchIt(); Util.liveExt("a");
    new Df() {}.liveDefault(); Util.liveSusp(null); Util.susp2(null); Util.getTopInit();
    Fi r = () -> liveJLambda(); r.run(); IntSupplier s = Util::liveMref; s.getAsInt(); IntSupplier s2 = Util::mrefRen; s2.getAsInt(); Util.defRen();
    new Dt(1).copy(2); new Gen<String>().liveGen("a");
    Util.useBase(new KBase() { public int getName() { return liveJName(); } });
    KBase q = new JK(); Util.useBase(q); Supplier<Mk> mk = Mk::new; mk.get().liveMk(); Function<Integer, int[]> arr = int[]::new; 
    class Loc { int z; Loc() { z = liveLocCtor(); } int liveLoc() { return TKt.t(); } } new Loc().liveLoc();
    new Main().inst(); try (Res rs = new Res()) { } for (Object o : new Itb()) {} Rec rc = new Rec(1); rc.liveRec(); rc.v();
    Object ob = new Str(); String z = "" + ob; assert ob.hashCode() > 0; I2.liveIStatic(); switch (new Main().liveSw()) { default: }
    int sum = new Main() { { liveInst(); } }.x; Thread th = new Thread(Main::liveThread); th.start(); th.join();
  }
  static int liveInst() { return TKt.t(); } static void liveThread() { TKt.t(); }
  int x = liveFieldInit(); { liveInstInit(); } static { liveStaticInit(); }
  static int liveFieldInit() { return TKt.t(); } static int liveInstInit() { return TKt.t(); } static int liveStaticInit() { return TKt.t(); }
  void inst() { IntSupplier s = this::liveThis; s.getAsInt(); Inner i = this.new Inner(); i.liveInner(); }
  int liveThis() { return TKt.t(); } int liveSw() { return TKt.t(); }
  class Inner { int liveInner() { return TKt.t(); } }
  static int liveJLambda() { return TKt.t(); } static int liveJName() { return TKt.t(); } static int liveLocCtor() { return TKt.t(); }
}
class JK extends KBase { public int getName() { return liveJK(); } private int liveJK() { return TKt.t(); } }
class Mk { int liveMk() { return TKt.t(); } }
class Res implements AutoCloseable { public void close() { liveClose(); } private void liveClose() { TKt.t(); } }
class Itb implements Iterable<Object> { public java.util.Iterator<Object> iterator() { liveItr(); return java.util.Collections.emptyIterator(); } private void liveItr() { TKt.t(); } }
record Rec(int v) { Rec { liveRecCtor(); } int liveRec() { return TKt.t(); } static int liveRecCtor() { return TKt.t(); } public int v() { liveRecAcc(); return v; } void liveRecAcc() { TKt.t(); } }
class Str { public String toString() { liveStr(); return ""; } private void liveStr() { TKt.t(); } }
interface I2 { static int liveIStatic() { return TKt.t(); } }
