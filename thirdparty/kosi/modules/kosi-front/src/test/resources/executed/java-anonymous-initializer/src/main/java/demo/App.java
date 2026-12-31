package demo;
public class App { public static void main(String[] a) { }
  void dead() { new Object() { int q; { q = 1; } int g() { return q; } }.g(); } }
