package demo.u7;
public class App { public interface Ev { int id(); default String show() { return render(id()); } static String render(int i) { return "" + i; } } public enum K implements Ev { A; public int id() { return 1; } }
 public static final Ev LAM = () -> 3; public static void main(String[] a) { K.A.show(); } }
