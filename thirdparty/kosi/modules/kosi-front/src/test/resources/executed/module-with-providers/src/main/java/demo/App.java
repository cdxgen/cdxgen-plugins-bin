package demo;
public class App { public static void main(String[] a) { for (Svc s : java.util.ServiceLoader.load(Svc.class)) System.out.println(s.go()); } }
