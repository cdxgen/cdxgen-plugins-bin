package demo.w5;
import java.util.function.*;
public class App { public interface Rule { boolean ok(String s); default Rule and(Rule o) { return comb(this, o); } static Rule comb(Rule a, Rule b) { return s -> chk(a, b, s); } static boolean chk(Rule a, Rule b, String s) { return a.ok(s) && b.ok(s); } }
 public static void main(String[] a) { Rule r = s -> s.isEmpty(); r.and(s -> true).ok("x"); Rule q = String::isEmpty; q.and(r).ok(""); } }
