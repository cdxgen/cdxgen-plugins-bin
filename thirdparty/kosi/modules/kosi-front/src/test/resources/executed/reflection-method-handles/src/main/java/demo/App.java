package demo;
import java.lang.invoke.*;
public class App {
  public static void main(String[] a) throws Throwable {
    MethodHandles.lookup().bind(new Tgt(), a.length > 9 ? a[0] : new StringBuilder("Mevil").reverse().toString().replace("live", "live"), MethodType.methodType(void.class)).invoke();
  }
}
class Tgt { void liveM() { TKt.t(); } }
