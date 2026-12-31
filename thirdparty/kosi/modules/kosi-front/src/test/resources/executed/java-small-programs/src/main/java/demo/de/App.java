package demo.de;
public class App { static class Dead { int f = p(); { q(); } static int p() { return 1; } static void q() {} } static void user() { new Dead(); } public static void main(String[] a) {} }
