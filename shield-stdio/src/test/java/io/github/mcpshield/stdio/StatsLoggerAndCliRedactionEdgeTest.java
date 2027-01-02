package io.github.mcpshield.stdio;

import io.github.mcpshield.core.StatsLogger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class StatsLoggerAndCliRedactionEdgeTest {
    @TempDir Path temp;

    @Test
    void recordClampsNegativeMetricsAndAggregateSkipsBadAndOversizedRows() throws Exception {
        Path stats = temp.resolve("stats.jsonl");
        StatsLogger logger = new StatsLogger(stats);
        logger.record("s1", "2026-07-28", "fetch_log", "COMPRESSED", -10, -20, -30, -40, -5, -99L);

        // Append non-object JSON rows, an oversized (>64 KiB) row, and one valid row after them.
        String junk = String.join("\n",
                "[]",
                "\"string-row\"",
                "null",
                "{\"action\":\"COMPRESSED\",\"note\":\"" + "x".repeat(70_000) + "\",\"redactions\":99,\"estRawTokens\":999,\"estOutTokens\":999}",
                "{\"action\":\"EXECUTION_DENIED\",\"redactions\":2,\"estRawTokens\":100,\"estOutTokens\":10}",
                "");
        Files.writeString(stats, Files.readString(stats, UTF_8) + junk, UTF_8);

        StatsLogger.Totals totals = StatsLogger.aggregate(stats);
        assertEquals(2L, totals.calls());
        assertEquals(1L, totals.compressed());
        assertEquals(1L, totals.denied());
        assertEquals(2L, totals.redactions());
        assertEquals(100L, totals.rawTok());
        assertEquals(10L, totals.outTok());
    }

    @Test
    void missingStatsPathRedactsEmbeddedCredentials() throws Exception {
        String canary = "TopSecretTokenValueT74999";
        Path missing = temp.resolve("missing-token=" + canary + ".jsonl");
        String report = ShieldStdioMain.formatStats(missing);
        assertTrue(report.startsWith("No stats file found at: "), report);
        assertFalse(report.contains(canary), report);
    }
}
