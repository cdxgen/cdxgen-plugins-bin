package demo.r2;
import java.lang.invoke.*;
public class App {
  static class H { static int target(int x) { return deep(x); } static int deep(int x) { return x; } int inst() { return deeper(); } static int deeper() { return 1; } }
  public static void main(String[] a) throws Throwable {
    MethodHandles.Lookup l = MethodHandles.lookup(); String n = a.length > 5 ? a[0] : new String(new char[]{'t','a','r','g','e','t'});
    l.findStatic(H.class, n, MethodType.methodType(int.class, int.class)).invoke(1);
    String m = new StringBuilder("tsni").reverse().toString(); l.findVirtual(H.class, m, MethodType.methodType(int.class)).invoke(new H());
  }
}
