package demo;

import java.util.*;

public class JavaTypes {
    public static class Bean { private String name = first(); private int size; private boolean open; private static String first() { return "f"; } public String getName() { return got(); } private String got() { return name; } public void setName(String n) { name = put(n); } private String put(String n) { return n; } public int getSize() { return size + zero(); } private int zero() { return 0; } public void setSize(int n) { size = n; sizeSet(); } private void sizeSet() {} public boolean isOpen() { return opened(); } private boolean opened() { return open; } public void setOpen(boolean b) { open = b; openSet(); } private void openSet() {} }
    public interface Work { String work(String s); default String twice(String s) { return work(s) + work(s); } }
    public static Work worker() { return s -> workerBody(s); }
    private static String workerBody(String s) { return s; }
    public static String run(Work w) { return w.twice("r"); }
    public static abstract class Converter<A, B> { public abstract B convert(A a); public List<B> all(List<A> as) { List<B> r = new ArrayList<>(); as.forEach(a -> r.add(convert(a))); return r; } }
    public static abstract class AbstractLoop { public final void go() { for (int i = start(); i < 2; i++) body(i); } protected int start() { return 0; } protected abstract void body(int i); }
    public static class Words implements Iterable<String> { public Iterator<String> iterator() { return words().iterator(); } private List<String> words() { return List.of("w"); } }
    public record Point(int x, int y) { public Point { made(); } private static void made() {} public int x() { return xRead(); } private int xRead() { return x; } }
    public enum Color { RED { @Override public String shade() { return redShade(); } private String redShade() { return "r"; } }, BLUE; static { loaded(); } private static void loaded() {} public String shade() { return plain(); } private String plain() { return "p"; } }
    public static class Closing implements AutoCloseable { public void go() {} public void close() { closed(); } private void closed() {} }
    public static class Shown { @Override public String toString() { return text(); } private String text() { return "s"; } @Override public boolean equals(Object o) { return same(); } private boolean same() { return true; } @Override public int hashCode() { return 1; } }
    public record Ranked(int n) implements Comparable<Ranked> { public int compareTo(Ranked o) { return by(o); } private int by(Ranked o) { return n - o.n; } }
    public static class Holder { public static final String VALUE = value(); private static String value() { return "v"; } public static final int CONST = 3; }
    public static class Statics { public final Nested inner = nested(); private Nested nested() { return new Nested(); } public static Statics create() { return new Statics(); } public static class Nested { private String s = init(); private String init() { return "n"; } public String read() { return s; } public void touch() { touched(); } private void touched() {} } }
    public static class Builder { private int n; public Builder with(int v) { n += v; return next(); } private Builder next() { return this; } public String build() { return built(); } private String built() { return "b" + n; } }
    public static class Base { public static String inherited() { return below(); } private static String below() { return "i"; } }
    public static class Sub extends Base {}
    public static class Odd extends RuntimeException { @Override public String getMessage() { return odd(); } private String odd() { return "odd"; } }
    public static void fails() { throw thrown(); }
    private static Odd thrown() { return new Odd(); }
}
