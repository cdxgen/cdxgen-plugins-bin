package demo;

import demo.sub.Base;
import java.util.*;
import java.util.function.*;

public class App extends Base<String> {
    private static final Map<String, Supplier<String>> TABLE = new HashMap<>(); static { TABLE.put("a", App::fromTable); TABLE.put("b", () -> fromLambda()); }
    private static String fromTable() { return "t"; }
    private static String fromLambda() { return "l"; }
    App() { super(initial()); }
    private static String initial() { return "i"; }
    @Override protected String pre() { return super.pre() + before(); }
    private String before() { return "b"; }
    protected String step(String s) { return stepped(s) + helper(); }
    private String stepped(String s) { return s; }
    String post() { return never(); }
    private String never() { return "never"; }
    @Override protected String parted() { return "own" + super.parted(); }
    interface A { default String who() { return "A" + tail(); } String tail(); }
    interface B extends A { default String tail() { return tailed(); } private String tailed() { return "B"; } }
    static class C implements B {}
    static class D extends C { public String who() { return "D" + super.who(); } }
    static class Stat { static String create() { return created(); } private static String created() { return "stat"; } }
    static class Sub extends Stat {}
    static class Swap { String one(Object o) { return "object" + any(); } String one(String s) { return "string" + text(); } private String any() { return "."; } private String text() { return ","; } }
    static class Fluent<S extends Fluent<S>> { @SuppressWarnings("unchecked") S self() { return (S) this; } S add() { added(); return self(); } private void added() {} String end() { return ended(); } String ended() { return "end"; } }
    static class Wide extends Fluent<Wide> { Wide more() { return self(); } @Override String ended() { return widened(); } private String widened() { return "wide"; } }
    static class Outer { private final String n = "n"; class In extends Outer { String read() { return Outer.this.named() + super.named() + named(); } } String named() { return n + names(); } private String names() { return "s"; } }
    static abstract class Kind { static final Kind X = new Kind() { String kind() { return kindX(); } private String kindX() { return "x"; } }; abstract String kind(); static Kind of() { return X; } }
    static <T extends Comparable<T>> T best(List<? extends T> l) { T b = null; for (T t : l) if (b == null || t.compareTo(b) > 0) b = t; return b; }
    static class Num implements Comparable<Num> { public int compareTo(Num o) { return compared(); } private int compared() { return 1; } }
    static String matched(Object o) { if (o instanceof Num n && n.compared() > 0) return positive(); return o instanceof String s ? stringed(s) : "?"; }
    private static String positive() { return "pos"; }
    private static String stringed(String s) { return s; }
    static int yields(int n) { return switch (n) { case 1: yield one(); default: { int r = rest(); yield r; } }; }
    private static int one() { return 1; }
    private static int rest() { return 0; }
    public static void main(String... args) {
        System.out.println(new App().run() + new App().new Part().part()); TABLE.values().forEach(s -> System.out.println(s.get()));
        System.out.println(new D().who() + Sub.create() + new Swap().one("s") + new Swap().one((Object) "s") + new Wide().add().more().end()); Outer o = new Outer(); System.out.println(o.new In().read());
        System.out.println(Kind.of().kind() + best(List.of(new Num(), new Num())).compared() + matched(new Num()) + matched("s") + yields(1) + yields(2));
        BiFunction<App, String, String> f = App::step; System.out.println(f.andThen(App::after).apply(new App(), "x")); Function<Outer, Outer.In> none = x -> x.new In(); System.out.println(none.apply(o).read());
        int[] counts = new int[size()]; counts[0] = args.length > 0 ? 0 : given(); for (int i = from(); i < to(); i += by()) counts[0]++; System.out.println(counts[0]); assert checked() : "no"; char c = "ab".charAt(at()); System.out.println(c); throwing();
    }
    private static String after(String s) { return s; }
    private static int size() { return 1; }
    private static int given() { return 5; }
    private static int from() { return 0; }
    private static int to() { return 1; }
    private static int by() { return 1; }
    private static boolean checked() { return true; }
    private static int at() { return 0; }
    private static void throwing() { try { throw raised(); } catch (IllegalStateException | IllegalArgumentException e) { multi(); } }
    private static RuntimeException raised() { return new IllegalStateException(); }
    private static void multi() {}
}
