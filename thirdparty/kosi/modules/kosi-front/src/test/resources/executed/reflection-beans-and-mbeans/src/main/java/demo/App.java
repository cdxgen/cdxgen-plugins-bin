package demo;
import java.beans.*;
import java.lang.management.*;
import javax.management.*;
public class App {
  static class T1 { public void doIt() { d1(); } static void d1() {} } public static class T2 { public void other() { d2(); } static void d2() {} }
  public interface Ctl { void restart(); int getLoad(); } static class CtlImpl implements Ctl { public void restart() { rs(); } static void rs() {} public int getLoad() { return ld(); } static int ld() { return 1; } }
  public static void main(String[] a) throws Exception {
    new Statement(new T2(), "ot" + "her", new Object[0]).execute();
    MBeanServer s = ManagementFactory.getPlatformMBeanServer(); ObjectName n = new ObjectName("a:type=b"); s.registerMBean(new StandardMBean(new CtlImpl(), Ctl.class), n);
    s.invoke(n, new String(new char[]{'r','e','s','t','a','r','t'}), null, null); s.getAttribute(n, "Lo" + "ad");
  }
}
