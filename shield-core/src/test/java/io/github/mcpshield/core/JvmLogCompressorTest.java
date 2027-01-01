package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class JvmLogCompressorTest {
    private final JvmLogCompressor compressor = new JvmLogCompressor(List.of("com.erp."));

    private JvmLogCompressor.CompressionOutput summarize(String input) {
        var red = new RedactionEngine().redactText(input);
        return compressor.compress(red.redactedText(), "fixed", red.redactionCount(), "read", "search");
    }

    // Exercise the production ordering. Read the store directly, before any virtual-tool egress scrub.
    private String checkEvidence(String input, List<String> anchors, String... secrets) throws Exception {
        var config = new ShieldConfig(true, false, 1, Set.of(), Set.of(), Set.of("logs"),
                "shield_", 60, 65536, List.of("com.erp."), null);
        var store = new EvidenceStore(60, 65536);
        var handler = new McpProtocolHandler(config, new RedactionEngine(), store, compressor,
                new StatsLogger(null), "session", "upstream");
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}
                """);
        handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"logs","inputSchema":{"type":"object"}}]}}
                """);
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"logs","arguments":{}}}
                """);
        var mapper = new ObjectMapper();
        var response = handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":%s}]}}
                """.formatted(mapper.writeValueAsString(input)));
        String summary = mapper.readTree(response.respondToClient()).at("/result/content/0/text").asText();
        String handle = summary.lines().filter(line -> line.startsWith("handle_id: "))
                .findFirst().orElseThrow().substring("handle_id: ".length());
        var chunk = store.readChunk("session", "upstream", handle, 1, 200);
        assertEquals(EvidenceStore.Status.OK, chunk.status());
        assertEquals(input.split("\n", -1).length, chunk.totalLines());
        for (String secret : secrets) {
            assertAll(() -> assertFalse(summary.contains(secret), "Secret in summary"),
                    () -> assertFalse(chunk.content().contains(secret), "Secret in stored chunk"));
        }
        // Strict egress can remove the space before an already masked Authorization value.
        assertEquals(anchors, summary.lines().filter(line -> line.matches("L\\d+: .*"))
                .map(line -> line.replace("Authorization:[", "Authorization: [")).toList());
        assertTrue(chunk.content().lines().toList().containsAll(anchors), chunk.content());
        return chunk.content();
    }

    @Test
    void springChainScrubsBearerBeforeDetectingJvmSignals() throws Exception {
        checkEvidence("""
                APPLICATION FAILED TO START
                BeanCreationException: Authorization: Bearer T9AlphaOutOfMemoryError
                Caused by: java.io.IOException: Authorization: Bearer T9BetaMetaspace
                """, List.of(
                "L1: APPLICATION FAILED TO START",
                "L2: BeanCreationException: Authorization: [REDACTED:HTTP_SECRET_HEADER]",
                "L3: Caused by: java.io.IOException: Authorization: [REDACTED:HTTP_SECRET_HEADER]"),
                "T9Alpha", "T9Beta", "OutOfMemoryError", "Metaspace", "has_jvm_signal=true");
    }

    @Test
    void springFailureScrubsBothJdbcCredentials() throws Exception {
        checkEvidence("""
                starting
                APPLICATION FAILED TO START
                Description: jdbc:postgresql://T9Login:T9Pass@host/db
                """, List.of("L2: APPLICATION FAILED TO START",
                "L3: Description: jdbc:postgresql://[REDACTED:JDBC_URL_CREDENTIAL]@host/db"),
                "T9Login", "T9Pass");
    }

    @Test
    void pemBetweenOomAndSpikeCannotContributeFaultEvidence() throws Exception {
        String chunk = checkEvidence("""
                java.lang.OutOfMemoryError: Java heap space
                -----BEGIN PRIVATE KEY-----
                T9PemFirst GC(9) Pause Full 9999ms
                T9PemSecond BeanCreationException
                -----END PRIVATE KEY-----
                GC(4) Pause Young 701ms
                """, List.of("L1: java.lang.OutOfMemoryError: Java heap space",
                "L6: GC(4) Pause Young 701ms"), "T9PemFirst", "T9PemSecond", "9999ms", "BeanCreationException");
        var lines = chunk.lines().toList();
        for (int i = 1; i <= 4; i++) {
            assertEquals("L" + (i + 1) + ": [REDACTED:PRIVATE_KEY:LINE_" + i + "]", lines.get(i));
        }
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
    void monitorOwnersAndRepeatedBusinessFramesKeepTheirOwnAnchors() {
        String input = """
                Found 2 Java-level deadlocks:
                "first":
                    waiting to lock monitor 0x01 (object 0x11),
                    which is held by "second"
                "second":
                    waiting to lock monitor 0x02 (object 0x22),
                    which is held by "first"
                "first":
                    at com.erp.Lock.take(Lock.java:7)
                "second":
                    at com.erp.Lock.take(Lock.java:7)
                """;
        var result = summarize(input);
        assertTrue(result.hasBusinessStack());
        assertTrue(result.hasLockContention());
        assertFalse(result.insufficientEvidence());
        String[] lines = input.split("\n");
        for (int i = 0; i < lines.length; i++) {
            assertTrue(result.summaryText().contains("L" + (i + 1) + ": " + lines[i]));
        }
    }

    @Test
    void blockedThreadWithoutDeadlockBannerKeepsTopFrameAndLocks() {
        var result = summarize("""
                "worker" #1
                    java.lang.Thread.State: BLOCKED (on object monitor)
                    at java.lang.Object.wait(Native Method)
                    at com.erp.Lock.take(Lock.java:7)
                    - waiting to lock <0x12>
                    - locked <0x21>
                """);
        assertTrue(result.summaryText().contains("L1: \"worker\" #1"));
        assertTrue(result.summaryText().contains("L4:     at com.erp.Lock.take"));
        assertTrue(result.summaryText().contains("L5:     - waiting to lock <0x12>"));
        assertTrue(result.summaryText().contains("L6:     - locked <0x21>"));
        assertFalse(result.insufficientEvidence());
    }

    @Test
    void queryAndAuthCannotCreateSignalsOrReachStoredLines() throws Exception {
        checkEvidence("""
                GET https://ledger.internal/pay?token=xy&customer=FakeMetaspace
                Authorization: Bearer DUMMY_OutOfMemoryError
                HTTP/1.1 503 Service Unavailable
                Caused by: java.net.SocketTimeoutException: read timed out
                """, List.of("L1: GET https://ledger.internal/pay?[REDACTED:QUERY]",
                "L3: HTTP/1.1 503 Service Unavailable",
                "L4: Caused by: java.net.SocketTimeoutException: read timed out"),
                "token=xy", "FakeMetaspace", "DUMMY_OutOfMemoryError");
    }

    @Test
    void relativeQueryAndShortAuthorizationAreMaskedBeforeIndexing() {
        var redacted = new RedactionEngine().redactLogText(
                "GET /v1/pay?account=a&sig=xy HTTP/1.1\nProxy-Authorization: ab\nHTTP 504");
        assertEquals("GET /v1/pay?[REDACTED:QUERY] HTTP/1.1\nProxy-Authorization: [REDACTED:HTTP_SECRET_HEADER]\nHTTP 504",
                redacted.redactedText());
    }

    @Test
    void denseRetriesKeepLateNestedCauseAndStayBounded() {
        String input = "HTTP 502 Bad Gateway\n".repeat(500)
                + "java.util.concurrent.TimeoutException: deadline\n"
                + "Caused by: org.apache.http.conn.ConnectTimeoutException: connect\n"
                + "Caused by: java.net.ConnectException: refused\n";
        var result = summarize(input);
        assertEquals(result, summarize(input));
        assertTrue(result.hasCausedByChain());
        assertFalse(result.insufficientEvidence());
        assertTrue(result.summaryText().contains("L503: Caused by: java.net.ConnectException: refused"));
        assertTrue(result.summaryText().length() < 2000);
    }

    @Test
    void partialCyclesAndIsolatedGatewaySymptomsWarn() {
        for (String input : List.of("HTTP/2 504", "java.util.concurrent.TimeoutException",
                "Found one Java-level deadlock:\n\"first\" BLOCKED\n - waiting to lock <0x01>",
                "Found one Java-level deadlock:\n\"a\":\n - waiting to lock <1>\n"
                        + "\"a\":\n - waiting to lock <2>",
                "Found one Java-level deadlock:\n\"a\":\n - waiting to lock <1>\nFound 1 deadlock.\n"
                        + "\"b\" BLOCKED\n - waiting to lock <2>",
                "HTTP 502\nCaused by: java.net.SocketTimeoutException: read\n[truncated]")) {
            assertTrue(summarize(input).summaryText().contains("INSUFFICIENT_EVIDENCE_WARNING"));
        }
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
