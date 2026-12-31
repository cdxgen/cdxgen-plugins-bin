package demo;
public class Prov { public static Svc provider() { new Throwable("provider ran").printStackTrace(); return pr(); } static Svc pr() { return new Svc() { public int go() { return gg(); } int gg() { return 1; } }; } }
