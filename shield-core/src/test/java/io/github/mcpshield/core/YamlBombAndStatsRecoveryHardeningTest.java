package io.github.mcpshield.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class YamlBombAndStatsRecoveryHardeningTest {
    @TempDir Path dir;

    private ShieldConfig load(String yaml) throws IOException {
        return ShieldConfig.loadYaml(Files.writeString(dir.resolve("config.yaml"), yaml));
    }

    @Test
    void excessiveCollectionAliasesFailEvenWithValidMergedFields() throws IOException {
        String start = "<<: [&base {strictMode: false}";
        assertFalse(load(start + ", *base]").strictMode());
        IOException failure = assertThrows(IOException.class, () -> load(start + ", *base".repeat(51) + "]"));
        assertNull(failure.getCause());
    }

    @Test
    void unknownKeyDoesNotLeakInput() {
        IOException failure = assertThrows(IOException.class, () -> load("strictMode: true\nSECRET: value"));
        assertFalse(failure.getMessage().contains("SECRET"));
        assertNull(failure.getCause());
    }

    @Test
    void numericBoundsDoNotWrap() throws IOException {
        for (int value : new int[]{-1, 0, Integer.MAX_VALUE}) {
            ShieldConfig config = load("maxSummaryBytes: " + value + "\ncacheMaxBytes: " + value
                    + "\ncacheTtlSeconds: " + value);
            assertEquals(Math.max(JvmLogCompressor.MIN_SUMMARY_BYTES, value), config.maxSummaryBytes());
            assertEquals(Math.max(1024, value), config.cacheMaxBytes());
            assertEquals(Math.max(1, value), config.cacheTtlSeconds());
        }
        assertEquals(Integer.MAX_VALUE, load("thresholdBytes: 2147483647").thresholdBytes());
        assertEquals(Long.MAX_VALUE, load("cacheMaxBytes: 9223372036854775807").cacheMaxBytes());
        assertThrows(IOException.class, () -> load("thresholdBytes: 2147483648"));
        assertThrows(IOException.class, () -> load("cacheTtlSeconds: 9223372036854775807"));
    }

    @Test
    void duplicatePatternsRemainLiteralAndDenyWins() throws IOException {
        ShieldConfig config = load("""
                executeAllowlist: [fetch.*, fetch.*, blocked]
                executeDenylist: [blocked, blocked]
                compressAllowlist: [fetch.*, fetch.*]
                """);
        assertEquals(Set.of("fetch.*", "blocked"), config.executeAllowlist());
        assertEquals(Set.of("blocked"), config.executeDenylist());
        assertEquals(Set.of("fetch.*"), config.compressAllowlist());
        assertFalse(config.isExecutionAllowed("blocked"));
        assertFalse(config.isCompressionAllowed("fetch.log"));
    }

    @Test
    void emptyAndCommentOnlyUseDefaultsAndBomPreservesFields() throws IOException {
        assertEquals(ShieldConfig.defaults(), load(""));
        assertEquals(ShieldConfig.defaults(), load("# empty\n  # still empty\n"));
        assertFalse(load("\uFEFFstrictMode: false\n").strictMode());
    }

    @Test
    void rejectsDirectoryAndOversizedYamlEvenInsideComment() {
        assertThrows(IOException.class, () -> ShieldConfig.loadYaml(dir));
        assertThrows(IOException.class, () -> load("#" + "x".repeat(1024 * 1024)));
    }

    private static void record(StatsLogger logger, int tokens) {
        logger.record(null, null, null, "COMPRESSED", 10, 5, tokens, tokens, 1, 0);
    }

    @Test
    void firstRecordAfterCrashSurvivesUnterminatedFragment() throws IOException {
        Path file = dir.resolve("stats.jsonl");
        record(new StatsLogger(file), 3);
        Files.writeString(file, "{\"action\":\"COMP", java.nio.file.StandardOpenOption.APPEND);
        assertEquals(new StatsLogger.Totals(1, 1, 0, 1, 3, 3), StatsLogger.aggregate(file));
        record(new StatsLogger(file), 5);
        assertEquals(new StatsLogger.Totals(2, 2, 0, 2, 8, 8), StatsLogger.aggregate(file));
    }

    @Test
    void oversizedButParseableRowsAreDiscardedThroughEndOfLine() throws IOException {
        String row = "{\"action\":\"EXECUTION_DENIED\",\"redactions\":1,\"estRawTokens\":7,\"estOutTokens\":3}";
        Path file = Files.writeString(dir.resolve("stats.jsonl"),
                row + "\r\nbad\n" + " ".repeat(128 * 1024) + row + "\n{\n" + row);
        assertEquals(new StatsLogger.Totals(2, 0, 2, 2, 14, 6), StatsLogger.aggregate(file));
    }

    @Test
    void concurrentSnapshotsCountOnlyCompleteEvents() throws Exception {
        Path file = Files.createFile(dir.resolve("stats.jsonl"));
        int writers = 4, rounds = 20;
        var barrier = new CyclicBarrier(writers + 1);
        List<Future<?>> tasks = new ArrayList<>();
        try (var pool = Executors.newFixedThreadPool(writers + 1)) {
            for (int i = 0; i <= writers; i++) {
                boolean reader = i == writers;
                tasks.add(pool.submit(() -> {
                    StatsLogger logger = new StatsLogger(file);
                    for (int round = 0; round < rounds; round++) {
                        barrier.await(5, TimeUnit.SECONDS);
                        if (reader) {
                            var totals = StatsLogger.aggregate(file);
                            long n = totals.calls();
                            assertTrue(n >= round * writers && n <= (round + 1) * writers);
                            assertEquals(new StatsLogger.Totals(n, n, 0, n, 3 * n, 3 * n), totals);
                        } else {
                            record(logger, 3);
                        }
                    }
                    return null;
                }));
            }
            for (Future<?> task : tasks) task.get(20, TimeUnit.SECONDS);
        }
        long n = writers * rounds;
        assertEquals(new StatsLogger.Totals(n, n, 0, n, 3 * n, 3 * n), StatsLogger.aggregate(file));
    }

    @Test
    void tokenTotalsExceedSignedIntRange() throws IOException {
        Path file = dir.resolve("stats.jsonl");
        StatsLogger logger = new StatsLogger(file);
        record(logger, Integer.MAX_VALUE);
        record(logger, Integer.MAX_VALUE);
        long expected = 2L * Integer.MAX_VALUE;
        assertEquals(new StatsLogger.Totals(2, 2, 0, 2, expected, expected), StatsLogger.aggregate(file));
    }

    @Test
    void nonDirectoryParentCannotBreakRecordingCaller() throws IOException {
        Path parent = Files.writeString(dir.resolve("parent"), "unchanged");
        assertDoesNotThrow(() -> record(new StatsLogger(parent.resolve("stats.jsonl")), 1));
        assertEquals("unchanged", Files.readString(parent));
    }
}
