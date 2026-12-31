package demo;
import java.util.*;
public class App {
  public static void main(String[] a) throws Exception {
    Object o = new Tgt();
    Function2<Class<?>, java.lang.reflect.Method[]> f = Class::getDeclaredMethods;
    for (var m : f.apply(o.getClass())) m.invoke(o);
  }
  interface Function2<A, B> { B apply(A a) throws Exception; }
}
class Tgt { void liveM() { TKt.t(); } }
