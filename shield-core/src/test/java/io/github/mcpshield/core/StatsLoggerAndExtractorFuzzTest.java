package io.github.mcpshield.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class StatsLoggerAndExtractorFuzzTest {
    @TempDir Path dir;

    @Test
    void damagedRowsCannotContributeOrSwallowTheNextAppend() throws Exception {
        Path file = dir.resolve("events.jsonl");
        String row = "{\"action\":\"COMPRESSED\",\"redactions\":1,\"estRawTokens\":12,\"estOutTokens\":3}";
        byte[] data = String.join("\r\n", row, "null", "[]", "false", "17", "\"string\"",
                row.replace("12", "2147483648"), row.replace("12", "-1"), row.replace("12", "1e999"),
                row.replace("12", "9".repeat(2000)), row.replace("12", "1,\"estRawTokens\":2"),
                row + row, row.replace("COMPRESSED", "COMPRESSED#"), row, row.substring(0, 25)).getBytes(UTF_8);
        for (int i = 0; i < data.length; i++) {
            if (data[i] == '#') data[i] = (byte) 0xff;
        }
        Files.write(file, data);
        new StatsLogger(file).record(null, null, null, "EXECUTION_DENIED", 0, 0, 2, 1, 0, 0);
        assertEquals(new StatsLogger.Totals(3, 2, 1, 2, 26, 7), StatsLogger.aggregate(file));
    }

    @Test
    void concurrentWritersClampAndAccumulateWithoutIntWrap() throws Exception {
        Path file = dir.resolve("events.jsonl");
        int min = Integer.MIN_VALUE, max = Integer.MAX_VALUE;
        var start = new CountDownLatch(1);
        List<Future<?>> results = new ArrayList<>();
        try (var pool = Executors.newFixedThreadPool(6)) {
            for (int i = 0; i < 6; i++) {
                results.add(pool.submit(() -> {
                    var writer = new StatsLogger(file);
                    start.await();
                    for (int j = 0; j < 32; j++) {
                        writer.record("marker", "marker", "marker", j % 2 == 0 ? "COMPRESSED" : "marker",
                                min, max, max, min, max, Long.MIN_VALUE);
                    }
                    return null;
                }));
            }
            start.countDown();
            for (var result : results) result.get();
        }
        long n = 6 * 32;
        assertEquals(new StatsLogger.Totals(n, n / 2, 0, n * max, n * max, 0), StatsLogger.aggregate(file));
        assertTrue(Files.readAllLines(file).stream().allMatch(line ->
                !line.contains("marker") && line.contains("\"rawBytes\":0,") && line.contains("\"latencyMs\":0")));
    }

    @Test
    void mixedEncodingDoesNotOverflowSummaryRedactions() {
        // A Latin-1 byte decoded as UTF-8 beside a valid Unicode exception message.
        String broken = new String(new byte[]{(byte) 0xe9}, UTF_8);
        String input = "java.lang.RuntimeException: café " + broken + " pass\033[0mword=fixtureMarker\n"
                + "    at org.demo.Job.run(Job.java:42)";
        var masked = new RedactionEngine().redactLogText(input);
        String summary = new JvmLogCompressor(List.of("org.demo."))
                .compress(masked.redactedText(), "h", Integer.MAX_VALUE, "read", "search").summaryText();
        assertTrue(summary.contains("café \ufffd"));
        assertFalse(summary.contains("fixtureMarker"));
        assertTrue(summary.contains("redactions_applied=" + Integer.MAX_VALUE));
    }

    @Test
    void binaryAndColoredEvidencePreservesFramesWithoutControlCodesOrValues() {
        var compressor = new JvmLogCompressor(List.of("org.demo."));
        var random = new Random(94);
        for (String separator : List.of("\033[31m", "\0", "\u009b32m")) {
            byte[] noise = new byte[128];
            random.nextBytes(noise);
            String input = new String(noise, UTF_8) + "\njava.lang.RuntimeException: 故障 pass"
                    + separator + "word=fixtureMarker\n\033[0m\tat org.demo.Job.run(Job.java:42)";
            var masked = new RedactionEngine().redactLogText(input);
            var output = compressor.compress(masked.redactedText(), "h", masked.redactionCount(), "read", "search");
            String summary = output.summaryText();
            assertFalse(summary.contains("fixtureMarker"));
            assertTrue(summary.contains("[REDACTED"));
            assertTrue(summary.contains("故障"));
            assertTrue(summary.contains("Job.java:42"));
            assertTrue(output.hasBusinessStack());
            assertFalse(summary.matches("(?s).*[\\x00\\x1b\\x9b].*"));
            assertTrue(summary.getBytes(UTF_8).length <= compressor.maxSummaryBytes());
        }
    }
}
