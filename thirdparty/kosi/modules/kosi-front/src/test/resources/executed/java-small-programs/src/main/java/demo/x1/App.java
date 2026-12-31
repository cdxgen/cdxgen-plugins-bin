package demo.x1;
import java.util.*;
import java.util.concurrent.*;
import java.lang.reflect.*;
public class App {
  interface Greeter { String hi(String s); default String bye() { return byeIn(); } private String byeIn() { return "b"; } }
  static class Real implements Greeter { public String hi(String s) { return rl(); } private String rl() { return "r"; } }
  static class Hand implements InvocationHandler { final Object t; Hand(Object t) { this.t = t; } public Object invoke(Object p, Method m, Object[] a) throws Throwable { return m.invoke(t, a); } }
  public static void main(String[] a) throws Exception {
    Greeter g = (Greeter) Proxy.newProxyInstance(App.class.getClassLoader(), new Class<?>[]{Greeter.class}, new Hand(new Real())); g.hi("x"); g.bye();
  }
}
