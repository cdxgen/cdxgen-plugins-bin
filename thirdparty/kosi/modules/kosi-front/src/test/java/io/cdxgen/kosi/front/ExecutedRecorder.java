package io.cdxgen.kosi.front;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Writes the name of each method that runs to the file {@code kosi.executed} names, once. */
public final class ExecutedRecorder {
    private static final Set<String> SEEN = ConcurrentHashMap.newKeySet();
    private static final Path FILE = Path.of(System.getProperty("kosi.executed"));

    private ExecutedRecorder() {}

    public static void ran(String method) {
        if (!SEEN.add(method)) return;
        synchronized (SEEN) {
            try {
                Files.writeString(FILE, method + "\n", StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        }
    }
}
