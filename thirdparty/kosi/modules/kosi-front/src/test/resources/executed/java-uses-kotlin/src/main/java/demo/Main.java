package demo;

import static demo.Shared.one;
import java.util.*;
import kotlin.coroutines.*;

public class Main {
    static class Dog extends Animal { Dog() { super("dog"); } public String sound() { return barked(); } private String barked() { return "woof"; } @Override protected int getLegs() { return super.getLegs() + legged(); } private int legged() { return 0; } }
    static class Done implements Continuation<String> { public CoroutineContext getContext() { return EmptyCoroutineContext.INSTANCE; } public void resumeWith(Object o) { resumed(); } private void resumed() {} }
    static class Doubled implements Op { public int run(int n) { return doubled(n); } private int doubled(int n) { return n * 2; } }
    public static void main(String[] args) throws Exception {
        System.out.println(one() + Shared.two(new int[] {1, 2}, n -> inLambda(n)) + Shared.top(List.of("a", "b")) + Shared.getShape("x")); Shared.setState(4); System.out.println(Shared.getState()); System.out.println(Shared.waiting(new Done()));
        Animal dog = new Dog(); dog.setLoud(true); System.out.println(dog.speak() + dog.isQuiet() + dog.walk() + dog.isLoud()); Animal cat = new Animal() { public String sound() { return meow(); } private String meow() { return "meow"; } }; System.out.println(cat.speak());
        Op op = n -> given(n); System.out.println(op.twice(1) + Op.plus().run(1) + Op.NONE.run(1) + new Doubled().twice(1) + Op.Companion.plus().run(2));
        try (Items items = new Items(2)) { for (int i : items) System.out.println(i); System.out.println("" + items + items.get(1) + items.total() + items.sizeOf() + items.field); }
        System.out.println(Level.LOW.next().next() + Level.valueOf("HIGH").getLabel() + Level.first() + Level.Companion.of(1)); switch (Level.first()) { case LOW -> low(); default -> other(); }
        Log.setLevel(3); Log.INSTANCE.write(Log.TAG); System.out.println(Log.list); List<String> l = new ArrayList<>(List.of("bb", "a")); l.sort(ByLength.INSTANCE); System.out.println(l);
        Outer o = Outer.Factory.make(); System.out.println(o.new In().up() + new Outer.Nest().free() + Outer.Only.INSTANCE.only()); System.out.println(new Pair3(1, "c").copy(2, "d").getB() + new Pair3(1, "c").equals(null));
        Res r = args.length == 0 ? Res.Bad.INSTANCE : new Res.Ok("v"); System.out.println(r instanceof Res.Bad b ? b.why() : ok()); Runnable run = dog::speak; run.run(); java.util.function.Function<Integer, Items> f = Items::new; System.out.println(f.apply(3).total());
    }
    private static int inLambda(int n) { return n; }
    private static int given(int n) { return n + 1; }
    private static void low() {}
    private static void other() {}
    private static String ok() { return "ok"; }
}
