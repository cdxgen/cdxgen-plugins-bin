package demo;
import java.util.*;
public class App {
  static abstract class Typed<T> { T made() throws Exception { var p = (java.lang.reflect.ParameterizedType) getClass().getGenericSuperclass(); return ((Class<T>) p.getActualTypeArguments()[0]).getDeclaredConstructor().newInstance(); } }
  static class Dto { Dto() { dtoC(); } static void dtoC() {} } static class Rd extends Typed<Dto> {}
  public static void main(String[] a) throws Exception { Object o = new Rd().made(); }
}
