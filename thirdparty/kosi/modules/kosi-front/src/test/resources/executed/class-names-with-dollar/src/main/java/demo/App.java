package demo;
public class App {
  static class LivePlug { LivePlug() { liveRun(); } static int liveRun() { return TKt.t(); } }
  public static void main(String[] a) throws Exception { Class.forName("demo.App$LivePlug").getDeclaredConstructor().newInstance(); 
    var p = new java.util.Properties(); try (var in = App.class.getResourceAsStream("/p.properties")) { p.load(in); } Loader.make(p.getProperty("impl")); }
}
class Loader { static void make(String n) throws Exception { java.beans.Beans.instantiate(App.class.getClassLoader(), n); } }
