package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class ShieldConfigAndStatsEdgeTest {
    @TempDir Path dir;

    private ShieldConfig load(String yaml) throws IOException {
        return ShieldConfig.loadYaml(Files.writeString(dir.resolve("config.yaml"), yaml));
    }

    @Test
    void missingFieldsKeepDefaultsAndUnknownFieldsFailClearly() throws Exception {
        assertEquals(ShieldConfig.defaults(), load(""));
        assertEquals(ShieldConfig.defaults(), load("{}"));
        ShieldConfig config = load("strictMode: false");
        assertFalse(config.strictMode());
        assertEquals(ShieldConfig.defaults().cacheTtlSeconds(), config.cacheTtlSeconds());
        assertThrows(IOException.class, () -> load("executeAllowlst: [only_this]"));
    }

    @Test
    void malformedOrMistypedPoliciesCannotSilentlyAllowEverything() {
        for (String yaml : List.of("executeAllowlist: [SECRET", "[SECRET]", "strictMode: SECRET",
                "executeAllowlist: SECRET", "executeAllowlist: [null]", "executeDenylist: [123]",
                "executeAllowlist: [SECRET]\nexecuteAllowlist: []")) {
            IOException failure = assertThrows(IOException.class, () -> load(yaml), yaml);
            assertNull(failure.getCause());
            assertFalse(failure.getMessage().contains("SECRET"));
        }
    }

    @Test
    void invalidPatternsFailWithoutEchoingInputAndMatchingStaysLiteral() throws Exception {
        for (String key : List.of("executeAllowlist", "compressAllowlist", "redactionPatterns")) {
            IOException failure = assertThrows(IOException.class, () -> load(key + ": ['[SECRET']"));
            assertNull(failure.getCause());
            assertFalse(failure.getMessage().contains("SECRET"));
        }
        ShieldConfig config = load("executeAllowlist: ['fetch.*']");
        assertTrue(config.isExecutionAllowed("fetch.*"));
        assertFalse(config.isExecutionAllowed("fetch_log"));
    }

    @Test
    void nonpositiveLimitsRespectExistingRuntimeMinima() throws Exception {
        for (int value : new int[]{Integer.MIN_VALUE, -1, 0}) {
            ShieldConfig config = load("maxSummaryBytes: " + value + "\ncacheTtlSeconds: " + value
                    + "\ncacheMaxBytes: " + value);
            assertEquals(JvmLogCompressor.MIN_SUMMARY_BYTES, config.maxSummaryBytes());
            assertEquals(1, config.cacheTtlSeconds());
            assertEquals(1024, config.cacheMaxBytes());
            assertEquals(64, ShieldConfig.normalizeStderrLineChars(value));
        }
    }

    @Test
    void extremeLimitsNeverWrapOrOverflowExpiration() throws Exception {
        ShieldConfig config = load("maxSummaryBytes: 2147483647\ncacheMaxBytes: 9223372036854775807"
                + "\ncacheTtlSeconds: 9223372036854775");
        assertEquals(Integer.MAX_VALUE, config.maxSummaryBytes());
        assertEquals(Long.MAX_VALUE, config.cacheMaxBytes());
        assertDoesNotThrow(() -> Instant.now().plusSeconds(config.cacheTtlSeconds()));
        assertEquals(65536, ShieldConfig.normalizeStderrLineChars(65536));
        assertEquals(Integer.MAX_VALUE / 16, ShieldConfig.normalizeStderrLineChars(Integer.MAX_VALUE));
        for (String yaml : List.of("maxSummaryBytes: 2147483648", "maxSummaryBytes: -2147483649",
                "cacheTtlSeconds: 9223372036854775807", "cacheMaxBytes: 9223372036854775808",
                "cacheMaxBytes: 1.5", "cacheTtlSeconds: .inf", "thresholdBytes: .NaN")) {
            assertThrows(IOException.class, () -> load(yaml), yaml);
        }
    }

    @Test
    void aggregateSkipsCorruptionAndIncompleteRowsBetweenValidEvents() throws Exception {
        Path file = Files.createFile(dir.resolve("stats.jsonl"));
        assertEquals(new StatsLogger.Totals(0, 0, 0, 0, 0, 0), StatsLogger.aggregate(file));
        String valid = "{\"action\":\"COMPRESSED\",\"estRawTokens\":21,\"estOutTokens\":4,\"redactions\":2}";
        Files.writeString(file, String.join("\n", "", " ", valid, "junk", "null", "[]", "{}",
                "{\"action\":\"COMPRESSED\"}", valid + " trailing", valid.replace("21", "-1"),
                valid.replace("21", "\"21\""), valid.replace("COMPRESSED", "EXECUTION_DENIED"),
                "{\"action\":"));
        assertEquals(new StatsLogger.Totals(2, 1, 1, 4, 42, 8), StatsLogger.aggregate(file));
    }

    @Test
    void jsonlContainsOnlyGeneratedTimestampKnownActionAndNumericCounters() throws Exception {
        Path file = dir.resolve("stats.jsonl");
        StatsLogger logger = new StatsLogger(file);
        String secret = "sk-SECRET-opaque\nBearer SECRET";
        for (String action : List.of("UPSTREAM_ERROR", "UPSTREAM_ERROR " + secret,
                "STRICT_REJECT_SECRET", "COMPRESSED_SECRET")) {
            logger.record(secret, secret, "fetch_" + secret, action, 50, 20, 12, 5, 1, 3);
        }
        assertFalse(Files.readString(file).contains("SECRET"));
        List<String> lines = Files.readAllLines(file);
        assertEquals(4, lines.size());
        ObjectMapper mapper = new ObjectMapper();
        for (int i = 0; i < lines.size(); i++) {
            JsonNode row = mapper.readTree(lines.get(i));
            assertEquals(8, row.size());
            Instant.parse(row.get("timestamp").textValue());
            assertEquals(i == 0 ? "UPSTREAM_ERROR" : "OTHER", row.get("action").textValue());
            for (String key : List.of("rawBytes", "outBytes", "estRawTokens", "estOutTokens",
                    "redactions", "latencyMs")) {
                assertTrue(row.get(key).isIntegralNumber());
            }
        }
    }

    @Test
    void concurrentWritersPreserveEveryEventExactlyOnce() throws Exception {
        Path file = dir.resolve("nested/stats.jsonl");
        var start = new CountDownLatch(1);
        List<Future<?>> writes = new ArrayList<>();
        try (var pool = Executors.newFixedThreadPool(6)) {
            for (int i = 0; i < 6; i++) {
                int base = i * 25;
                writes.add(pool.submit(() -> {
                    StatsLogger logger = new StatsLogger(file);
                    start.await();
                    for (int j = 0; j < 25; j++) {
                        logger.record(null, null, null, "COMPRESSED", base + j, 1, 2, 1, 0, 0);
                    }
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> write : writes) write.get(30, TimeUnit.SECONDS);
        }
        ObjectMapper mapper = new ObjectMapper();
        Set<Integer> ids = new HashSet<>();
        for (String line : Files.readAllLines(file)) {
            assertTrue(ids.add(mapper.readTree(line).get("rawBytes").intValue()));
        }
        assertEquals(150, ids.size());
        assertEquals(new StatsLogger.Totals(150, 150, 0, 0, 300, 150), StatsLogger.aggregate(file));
    }
}
