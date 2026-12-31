package demo; public class App { public static void main(String[] a) { new Sq(1).f(); } } record Sq(int a) implements S { int f() { return 1; } } interface S {}
