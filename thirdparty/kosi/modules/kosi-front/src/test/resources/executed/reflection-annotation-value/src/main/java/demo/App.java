package demo;
import java.lang.annotation.*;
public class App {
  @Retention(RetentionPolicy.RUNTIME) @interface With { Class<? extends Task> value(); }
  interface Task { void go(); }
  static class Impl implements Task { Impl() { inCtor(); } static void inCtor() {} public void go() { inGo(); } static void inGo() {} }
  @With(Impl.class) static class Host {}
  public static void main(String[] a) throws Exception { new Host().getClass().getAnnotation(With.class).value().getDeclaredConstructor().newInstance().go(); }
}
