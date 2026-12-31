package demo;
import java.util.*;
import java.util.stream.*;
public class App {
  public static void main(String[] a) throws Exception {
    List<String> names = List.of("demo.Plu" + "gA".toString());
    Function2<String, Class<?>> f = Class::forName;
    for (String n : names) f.apply(n).getDeclaredConstructor().newInstance();
  }
  interface Function2<A, B> { B apply(A a) throws Exception; }
}
class PlugA { PlugA() { livePlug(); } static int livePlug() { return TKt.t(); } }
