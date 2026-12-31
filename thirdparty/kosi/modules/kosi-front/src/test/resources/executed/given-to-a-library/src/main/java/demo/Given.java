package demo;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;
import java.util.concurrent.*;

class Given {
    static class Once implements Runnable { public void run() { ran(); } private void ran() {} }
    static class Tick extends TimerTask { private final CountDownLatch latch; Tick(CountDownLatch latch) { this.latch = latch; } public void run() { ticked(); } private void ticked() { latch.countDown(); } }
    static class Visitor extends SimpleFileVisitor<Path> { @Override public FileVisitResult preVisitDirectory(Path p, BasicFileAttributes a) { return visited(); } private FileVisitResult visited() { return FileVisitResult.SKIP_SUBTREE; } }
    static class Words implements Iterable<String> { public Iterator<String> iterator() { return new Letters(); } }
    static class Letters implements Iterator<String> { private int n; public boolean hasNext() { return more(); } private boolean more() { return n++ < 1; } public String next() { return one(); } private String one() { return "a"; } }
    static class Down implements Comparator<Integer> { public int compare(Integer a, Integer b) { return down(a, b); } private int down(int a, int b) { return b - a; } }
    static class Rank implements Comparable<Rank> { public int compareTo(Rank o) { return ranked(); } private int ranked() { return 0; } }
    static class Shut implements AutoCloseable { public void close() { shut(); } private void shut() {} }

    private final Runnable kept = new Once();

    static void go() throws Exception {
        CountDownLatch latch = new CountDownLatch(1);
        Timer timer = new Timer(true);
        timer.schedule(new Tick(latch), 1);
        latch.await();
        Files.walkFileTree(Path.of("."), new Visitor());
        System.out.println(String.join(",", new Words()));
        List<Integer> numbers = new ArrayList<>(List.of(1, 2));
        numbers.sort(new Down());
        Rank[] ranks = { new Rank(), new Rank() };
        Arrays.sort(ranks);
        try (Shut shut = new Shut()) { System.out.println(numbers); }
        ExecutorService pool = Executors.newSingleThreadExecutor();
        pool.submit(new Given().kept).get();
        pool.shutdown();
    }
}
