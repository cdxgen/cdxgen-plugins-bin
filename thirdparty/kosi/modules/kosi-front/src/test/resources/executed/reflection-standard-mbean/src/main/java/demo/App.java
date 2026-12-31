package demo;
import java.beans.*;
import java.lang.management.*;
import javax.management.*;
public class App {
  public interface Ctl { void restart(); int getLoad(); } static class CtlImpl implements Ctl { public void restart() { rs(); } static void rs() {} public int getLoad() { return ld(); } static int ld() { return 1; } }
  public static void main(String[] a) throws Exception {
    MBeanServer s = ManagementFactory.getPlatformMBeanServer(); ObjectName n = new ObjectName("a:type=b"); s.registerMBean(new StandardMBean(new CtlImpl(), Ctl.class), n);
    for (MBeanOperationInfo o : s.getMBeanInfo(n).getOperations()) s.invoke(n, o.getName(), null, null);
  }
}
