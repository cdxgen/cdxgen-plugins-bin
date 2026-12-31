package demo.l4;
import java.util.*;
public class App { enum K { A(k1()), B(k1()) { void z() { zz(); } void zz() {} }; K(int i) {} void z() {} static int k1() { return 1; } } enum K2 { A(kk1()); K2(int i) {} static int kk1() { return 1; } } enum K3 { A(kkk1()); K3(int i) {} static int kkk1() { return 1; } }
 public static void main(String[] a) throws Exception { for (Object k : K.class.getEnumConstants()) ((K) k).z(); EnumSet.allOf(K2.class); new EnumMap<K3, String>(K3.class); } }
