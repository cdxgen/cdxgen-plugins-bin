package demo;
public class App {
  public static void main(String[] a) { }
  void dead() { class Loc { int z; Loc() { z = 1; } Loc(int i) { z = i; } { z = 3; } int f() { return z; } } new Loc().f(); new Object() { int q; { q = 1; } int g() { return q; } }.g(); }
}
