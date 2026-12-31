package demo;

import java.util.*;
import java.util.function.*;

class App {
    static int started = begin();
    static int begin() { return 1; }
    static { ready(); }
    private static void ready() {}
    final int own = part();
    { block(); }
    App() { this(second()); }
    App(int n) { stored(n); }
    private static int second() { return 2; }
    private int part() { return 3; }
    private void block() {}
    private void stored(int n) {}

    public static void main(String[] args) throws Exception {
        System.out.println(new App().own + started);
        new App().inside();
        for (Op op : Op.values()) System.out.println(op.apply(2));
        System.out.println(Op.valueOf("ADD").apply(1) + EnumSet.allOf(Level.class).size() + Level.HIGH.rank());
        System.out.println(new Point(1, 2).sum() + new Point(3).x() + "" + new Point(1, 2).equals(new Point(1, 2)));
        System.out.println(describe(new Point(1, 2)) + describe(new Box("b")) + describe("s"));
        Greeter g = new Polite(); System.out.println(g.greet() + Greeter.of().greet() + new Polite().both());
        System.out.println(refs()); System.out.println(generic());
        try (Res a = new Res("a"); Res b = new Res("b")) { a.use(); } catch (IllegalStateException e) { caught(e); } finally { cleaned(); }
        StringBuilder sb = new StringBuilder(); for (String s : new Words()) sb.append(s); System.out.println(sb);
        System.out.println(Holder.VALUE + Consts.TABLE.size()); new Child().hello();
        List<Item> items = new ArrayList<>(List.of(new Item(2), new Item(1))); Collections.sort(items); System.out.println(items);
        items.sort(Comparator.comparing(Item::key).thenComparing(Item::other).reversed()); System.out.println(new HashSet<>(items).size());
        switch (Level.LOW) { case LOW -> low(); case HIGH -> high(); }
        System.out.println(varargs(1, 2)); label: for (int i = 0; ; i++) { while (more(i)) { continue label; } break; }
        int[] a = {index()}; a[pos()] += delta(); System.out.println(a[0]); Object lock = lock(); synchronized (lock) { locked(); }
        Runnable r = args.length == 0 ? App::yes : App::no; r.run(); System.out.println(((Supplier<Supplier<String>>) () -> () -> nested()).get().get());
    }

    void inside() {
        class Local { int n = init(); int init() { return outer(); } int go() { return n + App.this.outer(); } }
        System.out.println(new Local().go() + new Inner().new Deep().up());
        Runnable r = new Runnable() { int k = count(); int count() { return 1; } @Override public void run() { ran(k); } }; r.run();
        Runnable t = this::bound; t.run();
    }
    private int outer() { return 4; }
    private void ran(int n) {}
    private void bound() {}
    class Inner { int one() { return outer(); } class Deep { int up() { return one() + outer(); } } }

    enum Op implements IntUnaryOperator2 { ADD { int apply(int n) { return n + delta(); } private int delta() { return 1; } }, TWICE { int apply(int n) { return twice(n); } }; abstract int apply(int n); static int twice(int n) { return n * 2; } }
    interface IntUnaryOperator2 {}
    enum Level { LOW(rankOf(1)), HIGH(rankOf(2)); private final int rank; Level(int rank) { this.rank = checked(rank); } private static int rankOf(int n) { return n; } private int checked(int n) { return n; } int rank() { return rank; } }
    record Point(int x, int y) { Point { valid(x); } Point(int x) { this(x, other()); } int sum() { return x() + y; } private static void valid(int n) {} private static int other() { return 0; } public int y() { return seen(y); } private int seen(int n) { return n; } }
    sealed interface Thing permits Box, Bag {}
    record Box(String s) implements Thing {}
    static final class Bag implements Thing {}
    static String describe(Object o) { return switch (o) { case Point(int x, int y) when positive(x) -> point(y); case Box b -> box(b.s()); default -> unknown(); }; }
    private static boolean positive(int n) { return n > 0; }
    private static String point(int n) { return "p" + n; }
    private static String box(String s) { return s; }
    private static String unknown() { return "?"; }
    interface Greeter { String name(); default String greet() { return prefix() + name(); } private String prefix() { return fixed(); } static String fixed() { return "hi "; } static Greeter of() { return () -> lambdaName(); } static String lambdaName() { return "lambda"; } }
    interface Second { default String greet() { return "second"; } }
    static class Polite implements Greeter, Second { public String name() { return polite(); } private String polite() { return "sir"; } public String greet() { return Greeter.super.greet(); } String both() { return Second.super.greet() + greet(); } }
    static String refs() { Function<String, Item> make = s -> new Item(s.length()); Supplier<Polite> p = Polite::new; IntFunction<Item[]> array = Item[]::new; Function<Item, Integer> key = Item::key; Item item = new Item(3); Supplier<Integer> bound = item::other; BiFunction<Integer, Integer, Integer> st = App::plus; return "" + make.apply("abc").key() + p.get().greet() + array.apply(1).length + key.apply(item) + bound.get() + st.apply(1, 2); }
    static int plus(int a, int b) { return a + b; }
    static abstract class Conv<A, B> { abstract B turn(A a); B all(List<A> as) { B b = null; for (A a : as) b = turn(a); return b; } }
    static class Len extends Conv<String, Integer> { Integer turn(String s) { return len(s); } private int len(String s) { return s.length(); } }
    static String generic() { Conv<String, Integer> c = new Len(); return "" + c.all(List.of("ab")); }
    record Res(String n) implements AutoCloseable { void use() { throw new IllegalStateException(n); } public void close() { closed(); } private void closed() {} }
    private static void caught(Exception e) {}
    private static void cleaned() {}
    static class Words implements Iterable<String> { public Iterator<String> iterator() { return new Iterator<>() { int i; public boolean hasNext() { return left(); } private boolean left() { return i < 2; } public String next() { return word(i++); } }; } static String word(int i) { return "w" + i; } }
    static class Holder { static final String VALUE = made(); private static String made() { return "held"; } }
    interface Consts { List<String> TABLE = table(); static List<String> table() { return List.of("a"); } }
    static class Item implements Comparable<Item> { final int n; Item(int n) { this.n = n; } int key() { return n; } int other() { return more2(); } private int more2() { return 1; } public int compareTo(Item o) { return diff(o); } private int diff(Item o) { return n - o.n; } @Override public String toString() { return text(); } private String text() { return "i" + n; } @Override public int hashCode() { return hash(); } private int hash() { return n; } @Override public boolean equals(Object o) { return o instanceof Item i && i.n == n; } }
    private static void low() {}
    private static void high() {}
    private static int varargs(Integer... n) { return n.length; }
    private static boolean more(int i) { return i < 1; }
    private static int index() { return 5; }
    private static int pos() { return 0; }
    private static int delta() { return 1; }
    private static Object lock() { return new Object(); }
    private static void locked() {}
    private static void yes() {}
    private static void no() {}
    private static String nested() { return "nested"; }
    static class Base { Base() { hook(); } void hook() {} void hello() { say(); } protected void say() { System.out.println(word()); } String word() { return "base"; } }
    static class Child extends Base { @Override void hook() { early(); } private void early() {} @Override protected void say() { super.say(); Runnable r = super::say; r.run(); } @Override String word() { return changed(); } private String changed() { return "child"; } }
}
