package demo.u8;
public class App { public interface Ev { int id(); default String show() { return render(id()); } static String render(int i) { return "" + i; } }
 public static void main(String[] a) { Ev e = () -> 3; e.show(); } }
