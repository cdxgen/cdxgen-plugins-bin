package demo;
class JTask implements Runnable { public void run() {} } class JTask2 extends JTask { public void run() { live8(); } static int live8() { return TKt.t(); } }
class JStr { public String toString() { return ""; } } class JStr2 extends JStr { public String toString() { return "" + live9(); } static int live9() { return TKt.t(); } }
class JPl { public void run() { live10(); } static int live10() { return TKt.t(); } } class JMix extends JPl implements Runnable {}
class J { static void go() throws Exception { var a = new Thread(new JTask2()); a.start(); a.join(); java.util.List.of(new JStr2()).toString(); a = new Thread(new JMix()); a.start(); a.join(); } }
