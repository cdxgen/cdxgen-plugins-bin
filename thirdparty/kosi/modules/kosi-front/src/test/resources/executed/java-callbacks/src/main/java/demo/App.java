package demo;

import java.io.*;
import java.lang.invoke.*;
import java.lang.reflect.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.*;
import java.util.stream.*;

public class App {
    static class Copy implements Cloneable { int n = 1; @Override protected Object clone() throws CloneNotSupportedException { cloned(); return super.clone(); } private void cloned() {} }
    static class Key implements Comparable<Key> { final String s; Key(String s) { this.s = s; } public int compareTo(Key o) { return keyed(o); } private int keyed(Key o) { return s.compareTo(o.s); } @Override public boolean equals(Object o) { return o instanceof Key k && same(k); } private boolean same(Key k) { return k.s.equals(s); } @Override public int hashCode() { return hashed(); } private int hashed() { return s.length(); } @Override public String toString() { return "k" + shown(); } private String shown() { return s; } }
    static class Join implements Collector<String, StringBuilder, String> { public Supplier<StringBuilder> supplier() { return this::fresh; } private StringBuilder fresh() { return new StringBuilder(); } public BiConsumer<StringBuilder, String> accumulator() { return App::add; } public BinaryOperator<StringBuilder> combiner() { return (a, b) -> a.append(b); } public Function<StringBuilder, String> finisher() { return this::done; } private String done(StringBuilder b) { return b.toString(); } public Set<Characteristics> characteristics() { return Set.of(); } }
    private static void add(StringBuilder b, String s) { b.append(s); }
    static class Handler implements InvocationHandler { public Object invoke(Object p, Method m, Object[] a) { return handled(m); } private Object handled(Method m) { return m.getName().equals("get") ? "proxied" : null; } }
    static class Range extends Spliterators.AbstractIntSpliterator { int i; Range() { super(2, 0); } public boolean tryAdvance(IntConsumer c) { if (!advances()) return false; c.accept(i++); return true; } private boolean advances() { return i < 2; } }
    static class Old implements Enumeration<String> { int n; public boolean hasMoreElements() { return rest(); } private boolean rest() { return n < 1; } public String nextElement() { return element(n++); } private String element(int n) { return "e" + n; } }
    static class Quiet extends OutputStream { public void write(int b) { byteWritten(); } private void byteWritten() {} }
    static class Loader extends ClassLoader { @Override protected Class<?> findClass(String name) throws ClassNotFoundException { return sought(name); } private Class<?> sought(String name) { return String.class; } }
    static class Two { static String fixed() { return byName(); } private static String byName() { return "fixed"; } public String member() { return byMethod(); } private String byMethod() { return "member"; } }
    static class Job implements Callable<String>, Delayed { public String call() { return job(); } private String job() { return "job"; } public long getDelay(TimeUnit u) { return delay(); } private long delay() { return 0; } public int compareTo(Delayed o) { return 0; } }
    static class Watch extends FutureTask<String> { Watch(Callable<String> c) { super(c); } @Override protected void done() { finished(); } private void finished() {} }
    static class Text extends java.text.NumberFormat { public StringBuffer format(double n, StringBuffer b, java.text.FieldPosition p) { return b.append(number(n)); } private String number(double n) { return "d" + n; } public StringBuffer format(long n, StringBuffer b, java.text.FieldPosition p) { return b.append(whole(n)); } private String whole(long n) { return "l" + n; } public Number parse(String s, java.text.ParsePosition p) { return 0; } }
    static class Fmt implements Formattable { public void formatTo(Formatter f, int a, int b, int c) { f.format(formatted()); } private String formatted() { return "fmt"; } }

    public static void main(String[] args) throws Throwable {
        System.out.println(((Copy) new Copy().clone()).n + " " + new TreeMap<>(Map.of(new Key("b"), 1, new Key("a"), 2)) + new HashMap<>(Map.of(new Key("x"), 1)).get(new Key("x")) + List.of(new Key("z")).contains(new Key("z")));
        System.out.println(Stream.of("a", "b").collect(new Join()) + StreamSupport.intStream(new Range(), false).sum() + Collections.list(new Old()));
        System.out.println(((Supplier<?>) Proxy.newProxyInstance(App.class.getClassLoader(), new Class<?>[] {Supplier.class}, new Handler())).get());
        new PrintStream(new Quiet()).println("x"); System.out.println(new Loader().loadClass("no.Such"));
        System.out.println(MethodHandles.lookup().findStatic(Two.class, "fixed", MethodType.methodType(String.class)).invoke()); System.out.println(Two.class.getMethod("member").invoke(new Two()));
        for (Service s : ServiceLoader.load(Service.class)) System.out.println(s.serve()); System.out.println(ResourceBundle.getBundle("demo.Texts").getString("k"));
        Watch w = new Watch(new Job()); w.run(); System.out.println(w.get()); DelayQueue<Job> q = new DelayQueue<>(); q.add(new Job()); q.take(); System.out.println(new Text().format(1.5) + new Text().format(2) + String.format("%s", new Fmt()));
        CompletableFuture.runAsync(App::ranAsync).whenComplete((a, b) -> completed()).join(); var pool = Executors.newVirtualThreadPerTaskExecutor(); pool.submit(() -> submitted()).get(); pool.close(); Thread.ofVirtual().start(App::virtual).join();
        Object groups = IntStream.range(0, 3).filter(App::odd).mapToObj(i -> labelled(i)).collect(Collectors.groupingBy(App::group, TreeMap::new, Collectors.mapping(App::mapped, Collectors.toList()))); System.out.println(groups);
        System.out.println(Stream.iterate(1, App::next).limit(3).reduce(0, App::sum) + Arrays.stream(new Integer[] {2, 1}).sorted(App::down).findFirst().map(App::first).orElseThrow(App::none)); Object o = new Object() { int hidden() { return 3; } @Override public String toString() { return "o" + hidden(); } }; System.out.println(o);
        var value = new Object() { int counter = begin(); int begin() { return 1; } void up() { counter++; } }; value.up(); System.out.println(value.counter); AutoCloseable c = App::closed; try (c) { opened(); }
    }
    private static void ranAsync() {}
    private static void completed() {}
    private static String submitted() { return ""; }
    private static void virtual() {}
    private static boolean odd(int n) { return n % 2 == 1; }
    private static String labelled(int n) { return "l" + n; }
    private static int group(String s) { return s.length(); }
    private static String mapped(String s) { return s; }
    private static int next(int n) { return n + 1; }
    private static int sum(int a, int b) { return a + b; }
    private static int down(int a, int b) { return b - a; }
    private static int first(int n) { return n; }
    private static RuntimeException none() { return new IllegalStateException(); }
    private static void closed() {}
    private static void opened() {}
}
