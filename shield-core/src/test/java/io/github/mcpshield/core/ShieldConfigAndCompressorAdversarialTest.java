package io.github.mcpshield.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ShieldConfigAndCompressorAdversarialTest {
    private static final String OOM = "java.lang.OutOfMemoryError: Java heap space";
    @TempDir Path dir;

    private ShieldConfig load(String yaml) throws IOException {
        return ShieldConfig.loadYaml(Files.writeString(dir.resolve("config.yaml"), yaml));
    }

    @Test
    void byteLimitsKeepZeroThresholdAndRespectSummaryFloor() throws IOException {
        for (int value : new int[]{Integer.MIN_VALUE, -1, 0, Integer.MAX_VALUE}) {
            var config = load("thresholdBytes: " + value + "\nmaxSummaryBytes: " + value);
            assertEquals(Math.max(0, value), config.thresholdBytes());
            assertEquals(Math.max(512, value), config.maxSummaryBytes());
            assertTrue(compress(OOM, value).summaryText().contains(OOM));
        }
    }

    @Test
    void unsupportedProfilesCannotSilentlySelectDefaults() {
        for (String profile : List.of("unknown", "''", "'   '", "")) {
            assertThrows(IOException.class, () -> load("profile: " + profile));
        }
    }

    private JvmLogCompressor.CompressionOutput compress(String text, int budget) {
        var result = new JvmLogCompressor(List.of("com.erp."), budget)
                .compress(text, "h", 0, "read", "search");
        assertTrue(StandardCharsets.UTF_8.newEncoder().canEncode(result.summaryText()));
        assertTrue(result.summaryText().getBytes(StandardCharsets.UTF_8).length <= Math.max(512, budget));
        return result;
    }

    @Test
    void mixedTerminatorsKeepSourceNumbersAndOriginalByteCount() {
        String text = "noise\r\njava.lang.RuntimeException: outer\rat com.erp.A.run(A.java:1)\nCaused by: " + OOM + "\r";
        var result = compress(text, 8192);
        assertEquals(5, result.totalLines());
        assertTrue(result.hasBusinessStack());
        assertTrue(result.hasCausedByChain());
        assertTrue(result.summaryText().contains("L4: Caused by: " + OOM));
        assertTrue(result.summaryText().contains("redacted_bytes=" + text.length()));
        assertFalse(result.summaryText().contains("\r"));
    }

    @Test
    void deepSuppressedAndCyclicFramesDoNotStarveAnotherRoot() {
        String loop = "\tat com.erp.A.run(A.java:1)\n\tat com.erp.B.run(B.java:2)\n";
        String text = "java.lang.RuntimeException: first\n"
                + ("\tSuppressed: java.io.IOException: closing\n\tCaused by: java.lang.IllegalStateException: nested\n"
                + loop).repeat(512)
                + "Caused by: " + OOM + "\n"
                + "java.lang.RuntimeException: second\n" + loop.repeat(256)
                + "Caused by: java.lang.IllegalArgumentException: second-root";
        var result = compress(text, 8192);
        assertTrue(result.hasBusinessStack());
        assertTrue(result.hasCausedByChain());
        assertTrue(result.hasJvmSignal());
        assertTrue(result.summaryText().contains("L2050: Caused by: " + OOM));
        assertTrue(result.summaryText().contains("second-root"));
        assertTrue(result.summaryText().contains("omitted"));
        String full = compress(text, Integer.MAX_VALUE).summaryText();
        assertTrue(full.contains("L2: \tSuppressed: java.io.IOException: closing"));
        assertTrue(full.contains("L3: \tCaused by: java.lang.IllegalStateException: nested"));
    }

    @Test
    void hugeSingleLineKeepsLateOomEvenInCompactFallback() {
        String text = "x".repeat(1_048_576) + " " + OOM;
        for (int budget : new int[]{8192, 512}) {
            var result = compress(text, budget);
            assertEquals(1, result.totalLines());
            assertTrue(result.hasJvmSignal());
            assertTrue(result.summaryText().contains(OOM));
        }
    }

    @Test
    void excerptCutsOnlyBetweenCompleteCodePoints() {
        for (int offset = 0; offset < 4; offset++) {
            String text = "x".repeat(offset) + "🚀".repeat(512);
            String summary = compress(text, 8192).summaryText();
            assertTrue(summary.contains("🚀"));
            assertTrue(summary.contains("[truncated"));
        }
    }
}
