package demo;
public class Bean {
  private String nm = ""; private boolean op;
  String getNm() { return gn(); } private String gn() { return nm; } void setNm(String s) { sn(s); } private void sn(String s) { nm = s; }
  boolean isOp() { return io(); } private boolean io() { return op; } void setOp(boolean b) { so(b); } private void so(boolean b) { op = b; }
  static class Kid extends Bean { @Override String getNm() { return kn(); } private String kn() { return "k"; } @Override void setNm(String s) { ks(); } private void ks() {} }
  static Bean make() { return mk(); } private static Bean mk() { return new Kid(); } static int CONSTY = cy(); static int cy() { return 1; }
  interface Lis { void on(Bean b); } void setLis(Lis l) { l.on(this); } Lis getLis() { return null; }
}
