package io.github.mcpshield.core;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class JvmLogCompressorTest {
    private final JvmLogCompressor compressor = new JvmLogCompressor(List.of("com.erp."));

    private JvmLogCompressor.CompressionOutput summarize(String input) {
        var red = new RedactionEngine().redactText(input);
        return compressor.compress(red.redactedText(), "fixed", red.redactionCount(), "read", "search");
    }

    @Test
    void pauseThresholdUsesEventDurationAndDoesNotDiagnoseLeak() {
        var result = summarize("""
                [920s][gc] GC(1) Pause Young 500ms
                [921s][gc] GC(2) Pause Young 0.49s
                [922s][gc] GC(3) Pause Young 300M->90M(512M) 500.001ms
                [Full GC (Allocation Failure) 800K->330K(1024K), 0.555 secs]
                request took 900ms
                """);
        assertTrue(result.hasJvmSignal());
        assertTrue(result.insufficientEvidence());
        assertTrue(result.summaryText().contains("INSUFFICIENT_EVIDENCE_WARNING"));
        assertFalse(result.summaryText().contains("GC(1)"));
        assertFalse(result.summaryText().contains("GC(2)"));
        assertFalse(result.summaryText().contains("request took"));
        assertTrue(result.summaryText().contains("L3: [922s][gc] GC(3) Pause Young 300M->90M(512M) 500.001ms"));
        assertTrue(result.summaryText().contains("L4: [Full GC (Allocation Failure) 800K->330K(1024K), 0.555 secs]"));
    }

    @Test
    void denseGcKeepsLongestPausesInSourceOrderWithStableTies() {
        String input = "GC(1) Pause Full 800ms\n".repeat(500)
                + "GC(2) Pause Full 920M->810M(1024M) 2.7s\n";
        String summary = summarize(input).summaryText();
        assertTrue(summary.contains("longest 8 of 501"));
        assertTrue(summary.contains("L7: GC(1)"));
        assertFalse(summary.contains("L8: GC(1)"));
        assertTrue(summary.contains("L501: GC(2) Pause Full 920M->810M(1024M) 2.7s"));
        assertTrue(summary.length() < input.length() / 10);
    }

    @Test
    void lateLongOomSurvivesBothGenericLimitsAndRepeatedCompression() {
        String oom = "java.lang.OutOfMemoryError: Cannot reserve " + "x".repeat(260) + " bytes of direct buffer memory";
        String input = "ClassLoader info\n".repeat(24)
                + "RuntimeException: older\n at com.erp.A.run(A.java:9)\n".repeat(9)
                + oom + "\n at com.erp.Export.run(Export.java:21)\n";
        var result = summarize(input);
        assertEquals(result, summarize(input));
        assertTrue(result.summaryText().contains("L43: " + oom));
        assertFalse(result.insufficientEvidence());
    }

    @Test
    void nestedOomAndSpringCauseSurviveStackFoldingAndInlineHints() {
        String input = """
                APPLICATION FAILED TO START
                BeanCreationException: Error creating bean 'catalog'
                    at org.springframework.Context.load(Context.java:42)
                Caused by: java.lang.OutOfMemoryError: Metaspace
                Description: cannot load catalog
                Action: check class loading
                """;
        var result = summarize(input);
        assertFalse(result.insufficientEvidence());
        assertTrue(result.hasCausedByChain());
        assertTrue(result.hasJvmSignal());
        assertEquals(1, result.summaryText().lines().filter("L4: Caused by: java.lang.OutOfMemoryError: Metaspace"::equals).count());
        assertTrue(result.summaryText().contains("L5: Description: cannot load catalog"));
        assertTrue(result.summaryText().contains("L6: Action: check class loading"));
    }

    @Test
    void wrappersAndCutOffStacksStillWarn() {
        for (String input : List.of(
                "APPLICATION FAILED TO START\nAction: check logs",
                "BeanCreationException: Error creating bean 'catalog'\n at com.erp.App.main(App.java:1)",
                "UnsatisfiedDependencyException: wiring\nCaused by: BeanCreationException: missing detail",
                "java.lang.OutOfMemoryError: Java heap space\n[truncated]",
                "RuntimeException: outer\n at com.erp.App.main(App.java:1)\nCaused by:")) {
            assertTrue(summarize(input).insufficientEvidence(), input);
        }
    }
}
