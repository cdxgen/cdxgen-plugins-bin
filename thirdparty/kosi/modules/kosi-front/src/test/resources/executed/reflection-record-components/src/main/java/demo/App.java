package demo;
public class App {
  static class Outer { static class Hid { Hid() { hidC(); } static void hidC() {} } record Rc(int q) { public int q() { return qIn(); } private static int qIn() { return 1; } } }
  public static void main(String[] a) throws Exception {
    for (Class<?> c : Outer.class.getDeclaredClasses()) if (!c.isRecord()) c.getDeclaredConstructors()[0].newInstance(); else c.getRecordComponents()[0].getAccessor().invoke(c.getDeclaredConstructors()[0].newInstance(1));
  }
}
