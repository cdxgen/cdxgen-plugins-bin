package demo;

import java.util.function.*;

class JavaSide {
    private final String value; JavaSide() { this(start()); } JavaSide(String v) { value = v; }
    private static String start() { return "s"; }
    static JavaSide of(int n) { return new JavaSide(numbered(n)); }
    private static String numbered(int n) { return "n" + n; }
    String getValue() { return read(); }
    private String read() { return value; }
    static String call(Function<String, String> f) { return f.apply("c"); }
    static String supply(Supplier<String> s) { return s.get(); }
    static abstract class Hook { abstract String on(String e); String fire() { return on("e"); } }
    enum Kind { A { String label() { return labelled(); } private String labelled() { return "a"; } }; abstract String label(); }
}
