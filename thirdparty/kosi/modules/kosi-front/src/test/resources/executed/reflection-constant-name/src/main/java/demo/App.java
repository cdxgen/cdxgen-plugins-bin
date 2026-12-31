package demo;
public class App { static final String N = "h"; static final char C = 'o'; static class Q { public void ho() { h(); } void h() {} public void h7() { h70(); } void h70() {} public void uni() { un(); } void un() {} public void hof() { hofI(); } void hofI() {} }
 public static void main(String[] a) throws Exception { Q.class.getMethod(N + C).invoke(new Q()); Q.class.getMethod(N + 7).invoke(new Q()); Q.class.getMethod("\u0075ni").invoke(new Q()); Q.class.getMethod(N + "\u006ff").invoke(new Q()); } }
