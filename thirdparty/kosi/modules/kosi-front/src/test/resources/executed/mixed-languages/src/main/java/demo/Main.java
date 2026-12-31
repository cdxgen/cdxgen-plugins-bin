package demo;

import kotlin.Unit;
import kotlin.jvm.functions.Function1;

public class Main {
    static class Impl implements Plugin { public String id() { return key(); } private String key() { return "impl"; } }
    static class Bones extends Skeleton { protected String body() { return flesh(); } private String flesh() { return "f"; } @Override protected String head() { return super.head() + "2"; } }
    public static void main(String[] args) {
        System.out.println(Registry.INSTANCE.add(new Impl()).getFirst() + Registry.size() + new Impl().getRank());
        System.out.println(new Bones().build() + new Maker().make() + new Maker("x", 2).make(3) + Maker.of(" y ").getName() + Maker.DEFAULT.getN() + Maker.Companion.plain());
        System.out.println(Tools.tagged("a", "b")); Tools.setSetting(12); System.out.println(Tools.getSetting());
        Function1<String, String> f = Main::mapped; System.out.println(Tools.apply(f) + Tools.apply(s -> inline(s)));
        Row r = new Row(1, "ab"); System.out.println(r.component1() + r.copy(2, "c").sum() + Mode.valueOf("ON").flip().flip().name());
        for (Mode m : Mode.values()) System.out.println(m.flip()); Flag flag = new Flag(true); System.out.println(flag.getState() + flag.isOpen());
        try { Tools.risky(); } catch (java.io.IOException e) { handled(e); }
        System.out.println(Tools.viaJava());
    }
    private static String mapped(String s) { return s; }
    private static String inline(String s) { return s; }
    private static void handled(Exception e) {}
}
