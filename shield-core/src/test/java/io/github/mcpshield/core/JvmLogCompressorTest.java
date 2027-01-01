package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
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

    // --- CS-011: Bounded UTF-8 summary, deterministic dedup/counting, omission notices, uncached safety ---

    @Test
    void cs011DenseRepeatedFaultsAreDeduplicatedCountedAndStrictlyBounded() {
        String input = "java.lang.OutOfMemoryError: Java heap space\n".repeat(400)
                + "BeanCreationException: Error creating bean 'orders'\n".repeat(300)
                + "Caused by: java.sql.SQLTimeoutException: pool exhausted\n".repeat(300);
        int rawBytes = input.getBytes(StandardCharsets.UTF_8).length;

        JvmLogCompressor bounded = new JvmLogCompressor(List.of("com.erp."), 4096);
        var out1 = bounded.compress(input, "h_dense", 0, "shield_read_chunk", "shield_search_output");
        var out2 = bounded.compress(input, "h_dense", 0, "shield_read_chunk", "shield_search_output");

        assertEquals(out1, out2, "Repeated compression must be deterministic");
        int outBytes = out1.summaryText().getBytes(StandardCharsets.UTF_8).length;
        assertTrue(outBytes <= 4096, "Summary UTF-8 bytes must stay within budget, got " + outBytes);
        assertTrue(outBytes < rawBytes / 10, "Dense duplicates must compress heavily, got " + outBytes + " vs " + rawBytes);
        assertTrue(out1.summaryText().contains("L1: java.lang.OutOfMemoryError: Java heap space [repeated x400, last L400]"));
        assertTrue(out1.summaryText().contains("L401: BeanCreationException: Error creating bean 'orders' [repeated x300, last L700]"));
        assertTrue(out1.summaryText().contains("L701: Caused by: java.sql.SQLTimeoutException: pool exhausted [repeated x300, last L1000]"));
    }

    @Test
    void cs011UniqueLongLinesAndMultibyteUtf8StayWithinBudgetAndReportOmissions() {
        StringBuilder sb = new StringBuilder();
        for (int i = 1; i <= 60; i++) {
            sb.append("java.lang.OutOfMemoryError: unique-oom-").append(i).append(' ')
                    .append("日志片段").append("z".repeat(1200)).append('\n');
        }
        String input = sb.toString();
        int rawBytes = input.getBytes(StandardCharsets.UTF_8).length;

        JvmLogCompressor bounded = new JvmLogCompressor(List.of("com.erp."), 2048);
        var out = bounded.compress(input, "h_long", 0, "shield_read_chunk", "shield_search_output");
        int outBytes = out.summaryText().getBytes(StandardCharsets.UTF_8).length;

        assertTrue(outBytes <= 2048, "Summary UTF-8 bytes must not exceed 2048, got " + outBytes);
        assertTrue(outBytes < rawBytes, "Summary must be strictly smaller than raw input");
        assertTrue(out.summaryText().contains("L1: java.lang.OutOfMemoryError: unique-oom-1"));
        assertTrue(out.summaryText().contains("[truncated +"), "Oversized single line must indicate truncation");
        assertTrue(out.summaryText().contains("omitted"), "Omitted anchor groups must be explicitly reported");
    }

    @Test
    void cs011UncachedTightBudgetNeverClaimsReadableHandle() {
        StringBuilder sb = new StringBuilder();
        for (int i = 1; i <= 40; i++) {
            sb.append("java.lang.OutOfMemoryError: uncached-oom-").append(i).append(' ')
                    .append("x".repeat(600)).append('\n');
        }
        JvmLogCompressor tight = new JvmLogCompressor(List.of("com.erp."), 640);
        var out = tight.compress(sb.toString(), null, 0, "shield_read_chunk", "shield_search_output");

        int outBytes = out.summaryText().getBytes(StandardCharsets.UTF_8).length;
        assertTrue(outBytes <= 640, "Tight uncached summary must respect UTF-8 budget, got " + outBytes);
        assertTrue(out.summaryText().contains("handle_id: NONE (OVER_CAPACITY)"));
        assertFalse(out.summaryText().contains("Verify Evidence On Demand"));
        assertFalse(out.summaryText().contains("shield_read_chunk"));
        assertFalse(out.summaryText().contains("shield_search_output"));
    }

    // --- CS-012: Conservative startup attribution across event boundaries & real vs prose truncation ---

    @Test
    void cs012CrossEventForwardOrderDoesNotBorrowLaterUnrelatedCauseForStartupFailure() {
        String input = """
                2026-06-01 10:00:00.100 ERROR [main] o.s.b.SpringApplication - Application run failed
                org.springframework.beans.factory.BeanCreationException: Error creating bean 'inventoryService'
                    at org.springframework.beans.factory.support.AbstractBeanFactory.doGetBean(AbstractBeanFactory.java:335)
                2026-06-01 10:01:00.200 WARN [health-check] com.erp.HealthProbe - background probe timed out
                java.lang.RuntimeException: probe failed
                    at com.erp.HealthProbe.ping(HealthProbe.java:42)
                Caused by: java.sql.SQLTimeoutException: read timed out
                """;
        var result = summarize(input);
        assertTrue(result.insufficientEvidence(),
                "Later unrelated Caused by must NOT resolve an earlier incomplete startup failure");
        assertTrue(result.summaryText().contains("INSUFFICIENT_EVIDENCE_WARNING"));
    }

    @Test
    void cs012CrossEventReverseOrderDoesNotOverwriteEarlierValidStartupRootCause() {
        String input = """
                2026-06-01 10:00:00.100 ERROR [main] o.s.b.SpringApplication - Application run failed
                org.springframework.beans.factory.BeanCreationException: Error creating bean 'dataSource'
                    at org.springframework.beans.factory.support.AbstractBeanFactory.doGetBean(AbstractBeanFactory.java:335)
                Caused by: java.sql.SQLTimeoutException: connection refused
                2026-06-01 10:02:00.500 WARN [http-nio-8080-exec-1] com.erp.ApiController - fallback handler failed
                java.lang.IllegalStateException: dynamic lookup failed
                    at com.erp.ApiController.resolve(ApiController.java:88)
                Caused by: org.springframework.beans.factory.BeanCreationException: dynamic prototype bean
                """;
        var result = summarize(input);
        assertFalse(result.insufficientEvidence(),
                "Later unrelated wrapper Caused by must NOT overwrite an earlier valid startup root cause");
        assertFalse(result.summaryText().contains("INSUFFICIENT_EVIDENCE_WARNING"));
    }

    @Test
    void cs012DistinguishesExceptionMessageTruncatedWordFromRealLogTruncation() {
        String proseTruncated = """
                2026-06-01 10:00:00.100 ERROR [main] o.s.b.SpringApplication - Application run failed
                org.springframework.beans.factory.BeanCreationException: Error creating bean 'auditMigrator'
                    at org.springframework.beans.factory.support.AbstractBeanFactory.doGetBean(AbstractBeanFactory.java:335)
                Caused by: java.sql.SQLException: Data truncated for column 'note' at row 1
                """;
        var proseResult = summarize(proseTruncated);
        assertFalse(proseResult.insufficientEvidence(),
                "Word 'truncated' inside exception message must not be treated as log truncation");

        String realTruncated = """
                2026-06-01 10:00:00.100 ERROR [main] o.s.b.SpringApplication - Application run failed
                org.springframework.beans.factory.BeanCreationException: Error creating bean 'auditMigrator'
                Caused by: java.sql.SQLTimeoutException: pool exhausted
                [output truncated]
                """;
        var realResult = summarize(realTruncated);
        assertTrue(realResult.insufficientEvidence(),
                "Explicit [output truncated] marker must flag insufficientEvidence");
    }

    // --- CS-013: Format-aware GC duration attribution & unknown marking ---

    @Test
    void cs013LegacyNestedSubphaseDurationsDoNotMaskOuterTotalPauseOrFabricateSpikes() {
        String input = """
                2026-06-01T10:00:01.100+0000: 12.345: [Full GC (System.gc()) [CMS: 1000K->900K(2000K), 0.1200000 secs] 1500K->900K(3000K), [Metaspace: 100K->100K(1000K)], 0.7800000 secs] [Times: user=0.80 sys=0.02, real=0.78 secs]
                2026-06-01T10:00:02.200+0000: 13.456: [GC (Allocation Failure) [PSYoungGen: 524288K->65536K(611840K)] 1048576K->620000K(2097152K), 0.4500000 secs] [Times: user=1.80 sys=0.05, real=0.45 secs]
                [2026-06-01T10:00:03.300+0000][info][gc] GC(10) Pause Young (Normal) (G1 Evacuation Pause) 512M->128M(1024M) 500ms
                [2026-06-01T10:00:04.400+0000][info][gc] GC(11) Pause Young (Normal) (G1 Evacuation Pause) 512M->128M(1024M) 500.001ms
                [2026-06-01T10:00:05.500+0000][info][gc] GC(12) Pause Full (G1 Compaction Pause) 900M->400M(1024M) 1.250s
                """;
        var result = summarize(input);
        String summary = result.summaryText();

        assertTrue(summary.contains("longest 3 of 3"), "Expected exactly 3 spikes (780ms, 500.001ms, 1250ms):\n" + summary);
        assertTrue(summary.contains("legacy-outer=1"));
        assertTrue(summary.contains("unified-tail=2"));
        assertTrue(summary.contains("L1: 2026-06-01T10:00:01.100+0000: 12.345: [Full GC (System.gc())"),
                "Nested 0.120s CMS subphase must not hide 0.780s outer Full GC pause");
        assertFalse(summary.contains("L2: "), "0.450s outer pause with user=1.80s must NOT be treated as a >500ms spike");
        assertFalse(summary.contains("L3: "), "Exact 500ms boundary must NOT be treated as >500ms");
        assertTrue(summary.contains("L4: [2026-06-01T10:00:04.400+0000][info][gc] GC(11) Pause Young"));
        assertTrue(summary.contains("L5: [2026-06-01T10:00:05.500+0000][info][gc] GC(12) Pause Full"));
    }

    @Test
    void cs013IndeterminateGcFormatsAreMarkedUnknownInsteadOfGuessingSubphase() {
        String input = """
                12.345: [Full GC (System.gc()) [CMS: 1000K->900K(2000K), 0.6200000 secs]
                [info][gc] GC(99) Pause Young subphase 120ms total 650ms
                """;
        var p1 = JvmLogCompressor.parseGcPause("12.345: [Full GC (System.gc()) [CMS: 1000K->900K(2000K), 0.6200000 secs]");
        assertTrue(p1.matchedEvent());
        assertEquals("unknown", p1.sourceFormat());
        assertTrue(p1.ms() < 0);

        var p2 = JvmLogCompressor.parseGcPause("[info][gc] GC(99) Pause Young subphase 120ms total 650ms");
        assertTrue(p2.matchedEvent());
        assertEquals("unknown", p2.sourceFormat());
        assertTrue(p2.ms() < 0);

        var result = summarize(input);
        assertTrue(result.summaryText().contains("unknown_duration_gc_events=2"));
        assertTrue(result.summaryText().contains("duration=unknown, count=2"));
        assertFalse(result.summaryText().contains("## GC Pause Spikes"));
    }

    // --- Audit #022 residual fixes (CS-011, CS-012, CS-013) ---

    @Test
    void cs011Minimum512ByteBudgetCachedAndUncachedAlwaysPreserveOmissionAndHandleContract() {
        String input = "java.lang.OutOfMemoryError: Java heap space\n".repeat(200);

        JvmLogCompressor minBudget = new JvmLogCompressor(List.of("com.erp."), 512);
        var cachedOut = minBudget.compress(input, "h_512", 0, "shield_read_chunk", "shield_search_output");
        int cachedBytes = cachedOut.summaryText().getBytes(StandardCharsets.UTF_8).length;
        assertTrue(cachedBytes <= 512, "512B cached summary must stay <= 512 bytes, got " + cachedBytes);
        assertTrue(cachedOut.summaryText().contains("handle_id: h_512"));
        assertTrue(cachedOut.summaryText().contains("omitted"), "512B cached summary must explicitly indicate omission:\n" + cachedOut.summaryText());
        assertTrue(cachedOut.summaryText().contains("shield_read_chunk"));
        assertFalse(cachedOut.summaryText().endsWith("## OOM Failure Evidence\n"), "Must never emit bare section header");

        var uncachedOut = minBudget.compress(input, null, 0, "shield_read_chunk", "shield_search_output");
        int uncachedBytes = uncachedOut.summaryText().getBytes(StandardCharsets.UTF_8).length;
        assertTrue(uncachedBytes <= 512, "512B uncached summary must stay <= 512 bytes, got " + uncachedBytes);
        assertTrue(uncachedOut.summaryText().contains("handle_id: NONE (OVER_CAPACITY)"));
        assertTrue(uncachedOut.summaryText().contains("omitted"), "512B uncached summary must explicitly indicate omission:\n" + uncachedOut.summaryText());
        assertFalse(uncachedOut.summaryText().contains("shield_read_chunk"));
        assertFalse(uncachedOut.summaryText().contains("shield_search_output"));
    }

    @Test
    void cs011LongBusinessStackChainUnderTightBudgetPreservesRootCauseInsteadOfAtomicDrop() {
        StringBuilder oomChain = new StringBuilder();
        oomChain.append("org.springframework.beans.factory.BeanCreationException: Error creating bean 'ledgerService'\n");
        for (int i = 1; i <= 35; i++) {
            oomChain.append("    at com.erp.ledger.LedgerPipeline.executeStage").append(i)
                    .append("(LedgerPipeline.java:").append(100 + i).append(")\n");
        }
        oomChain.append("Caused by: java.lang.OutOfMemoryError: Metaspace\n");
        oomChain.append("    at com.erp.ledger.ClassLoaderBridge.define(ClassLoaderBridge.java:42)\n");

        JvmLogCompressor tight = new JvmLogCompressor(List.of("com.erp."), 1200);
        var oomOut = tight.compress(oomChain.toString(), "h_chain", 0, "shield_read_chunk", "shield_search_output");
        int oomBytes = oomOut.summaryText().getBytes(StandardCharsets.UTF_8).length;
        assertTrue(oomBytes <= 1200, "Tight summary must stay <= 1200 bytes, got " + oomBytes);
        assertTrue(oomOut.summaryText().contains("L37: Caused by: java.lang.OutOfMemoryError: Metaspace"),
                "Root-cause OOM anchor must NOT be dropped when full business stack exceeds budget:\n" + oomOut.summaryText());
        assertTrue(oomOut.summaryText().contains("omitted"));

        StringBuilder genericChain = new StringBuilder();
        genericChain.append("java.lang.RuntimeException: batch export failed\n");
        for (int i = 1; i <= 35; i++) {
            genericChain.append("    at com.erp.export.ExportWorker.writeChunk").append(i)
                    .append("(ExportWorker.java:").append(200 + i).append(")\n");
        }
        genericChain.append("Caused by: java.io.IOException: No space left on device\n");
        genericChain.append("    at com.erp.export.DiskSink.flush(DiskSink.java:88)\n");

        var genericOut = tight.compress(genericChain.toString(), "h_gen", 0, "shield_read_chunk", "shield_search_output");
        int genericBytes = genericOut.summaryText().getBytes(StandardCharsets.UTF_8).length;
        assertTrue(genericBytes <= 1200, "Generic tight summary must stay <= 1200 bytes, got " + genericBytes);
        assertTrue(genericOut.summaryText().contains("L37: Caused by: java.io.IOException: No space left on device"),
                "Generic long stack chain must fall back to cause-only lines instead of atomic drop:\n" + genericOut.summaryText());
        assertTrue(genericOut.summaryText().contains("omitted"));
    }

    @Test
    void cs012ConsecutiveTimestampedBeanFailuresNeverBorrowOrHideUnresolvedEvent() {
        String forward = """
                2026-06-01 10:00:00.100 ERROR [main] BeanCreationException: Error creating bean 'firstService'
                    at org.springframework.beans.factory.support.AbstractBeanFactory.doGetBean(AbstractBeanFactory.java:335)
                2026-06-01 10:00:05.200 ERROR [main] BeanCreationException: Error creating bean 'secondService'
                    at org.springframework.beans.factory.support.AbstractBeanFactory.doGetBean(AbstractBeanFactory.java:335)
                Caused by: java.sql.SQLTimeoutException: connection pool timeout
                """;
        assertTrue(summarize(forward).insufficientEvidence(),
                "First unresolved timestamped BeanCreationException must NOT borrow second event's Caused by");

        String reverse = """
                2026-06-01 10:00:00.100 ERROR [main] BeanCreationException: Error creating bean 'firstService'
                    at org.springframework.beans.factory.support.AbstractBeanFactory.doGetBean(AbstractBeanFactory.java:335)
                Caused by: java.sql.SQLTimeoutException: connection pool timeout
                2026-06-01 10:00:05.200 ERROR [main] BeanCreationException: Error creating bean 'secondService'
                    at org.springframework.beans.factory.support.AbstractBeanFactory.doGetBean(AbstractBeanFactory.java:335)
                """;
        assertTrue(summarize(reverse).insufficientEvidence(),
                "Second unresolved timestamped BeanCreationException must still flag insufficientEvidence");

        String singleChain = """
                2026-06-01 10:00:00.100 ERROR [main] BeanCreationException: Error creating bean 'orderService'
                    at org.springframework.beans.factory.support.AbstractBeanFactory.doGetBean(AbstractBeanFactory.java:335)
                Caused by: org.springframework.beans.factory.UnsatisfiedDependencyException: wrapper
                Caused by: java.sql.SQLTimeoutException: connection pool timeout
                """;
        assertFalse(summarize(singleChain).insufficientEvidence(),
                "True single continuous startup chain with concrete Caused by must remain resolved");
    }

    @Test
    void cs013UnifiedGcStartEndPairingDistinguishesPairedUnclosedAndUnknownCompleted() {
        String pairedOnly = """
                [2026-06-01T10:00:01.000+0000][info][gc,start] GC(10) Pause Young (Normal) (G1 Evacuation Pause)
                [2026-06-01T10:00:01.520+0000][info][gc] GC(10) Pause Young (Normal) (G1 Evacuation Pause) 512M->128M(1024M) 520.5ms
                """;
        var pairedRes = summarize(pairedOnly);
        assertFalse(pairedRes.summaryText().contains("unknown_duration_gc_events"),
                "Normal paired [gc,start] must NOT be counted as unknown duration:\n" + pairedRes.summaryText());
        assertFalse(pairedRes.summaryText().contains("incomplete_gc_start_events"),
                "Paired [gc,start] with matching end must NOT be counted as incomplete:\n" + pairedRes.summaryText());
        assertTrue(pairedRes.summaryText().contains("longest 1 of 1"));
        assertTrue(pairedRes.summaryText().contains("L2: [2026-06-01T10:00:01.520+0000][info][gc] GC(10) Pause Young"));

        String mixed = """
                [2026-06-01T10:00:01.000+0000][info][gc,start] GC(10) Pause Young (Normal) (G1 Evacuation Pause)
                [2026-06-01T10:00:01.610+0000][info][gc] GC(10) Pause Young (Normal) (G1 Evacuation Pause) 512M->128M(1024M) 610ms
                [2026-06-01T10:00:02.000+0000][info][gc,start] GC(11) Pause Full (G1 Compaction Pause)
                [2026-06-01T10:00:03.000+0000][info][gc] GC(12) Pause Young subphase 120ms total 650ms
                """;
        var mixedRes = summarize(mixed);
        assertTrue(mixedRes.summaryText().contains("longest 1 of 1"), mixedRes.summaryText());
        assertTrue(mixedRes.summaryText().contains("unknown_duration_gc_events=1"), mixedRes.summaryText());
        assertTrue(mixedRes.summaryText().contains("incomplete_gc_start_events=1"), mixedRes.summaryText());
        assertTrue(mixedRes.summaryText().contains("Unclosed GC Start Events (missing_end, count=1)"), mixedRes.summaryText());
        assertTrue(mixedRes.summaryText().contains("L3: [2026-06-01T10:00:02.000+0000][info][gc,start] GC(11)"));
        assertTrue(mixedRes.summaryText().contains("L4: [2026-06-01T10:00:03.000+0000][info][gc] GC(12)"));
    }

    // --- Audit #023 / #024 fixes: CS-011 mixed-section contention & CS-014 downstream event ownership ---

    @Test
    void cs011MixedOomAndDenseGcUnder1024ByteBudgetNeverDropsOomAnchorAndTracksOmissionExplicitly() {
        StringBuilder sb = new StringBuilder();
        sb.append("java.lang.OutOfMemoryError: Java heap space\n");
        sb.append("    at com.erp.billing.InvoiceBatch.run(InvoiceBatch.java:77)\n");
        for (int i = 1; i <= 80; i++) {
            sb.append("[2026-06-01T10:00:").append(String.format("%02d", i % 60))
                    .append(".000+0000][info][gc] GC(").append(i)
                    .append(") Pause Full (G1 Compaction Pause) 900M->800M(1024M) ")
                    .append(600 + i).append("ms\n");
        }

        JvmLogCompressor bounded = new JvmLogCompressor(List.of("com.erp."), 1024);
        var out = bounded.compress(sb.toString(), "ev_abcdefghijklmnopqrst", 0, "shield_read_chunk", "shield_search_output");
        int outBytes = out.summaryText().getBytes(StandardCharsets.UTF_8).length;
        assertTrue(outBytes <= 1024, "Mixed OOM+GC summary must stay <= 1024 bytes, got " + outBytes);
        assertTrue(out.summaryText().contains("L1: java.lang.OutOfMemoryError: Java heap space"),
                "OOM anchor must NOT be starved out by competing GC section:\n" + out.summaryText());
        assertTrue(out.summaryText().contains("due to summary budget]") || out.summaryText().contains("due to max_summary_bytes budget]"),
                "Budget omission notice must be explicitly emitted:\n" + out.summaryText());

        // Prose containing the word "omitted" must NOT suppress our explicit budget omission notice
        String proseWithOmittedWord = "java.lang.OutOfMemoryError: omitted fields in payload\n".repeat(120);
        JvmLogCompressor minBudget = new JvmLogCompressor(List.of("com.erp."), 512);
        var proseOut = minBudget.compress(proseWithOmittedWord, "ev_abcdefghijklmnopqrst", 0, "shield_read_chunk", "shield_search_output");
        assertTrue(proseOut.summaryText().getBytes(StandardCharsets.UTF_8).length <= 512);
        assertTrue(proseOut.summaryText().contains("due to summary budget]")
                        || proseOut.summaryText().contains("due to max_summary_bytes budget]"),
                "Log prose word 'omitted' must NOT suppress real budget omission marker:\n" + proseOut.summaryText());
    }

    @Test
    void cs014DownstreamEventOwnershipResetsAcrossTimestampedRecords() {
        // Negative control: isolated HTTP 503 gateway symptom followed within 6 lines by an unrelated timestamped exception
        String isolatedThenUnrelated = """
                2026-06-01 10:00:00.100 WARN [gateway-1] HTTP 503 Service Unavailable upstream=https://pay.example.test/charge
                2026-06-01 10:00:01.200 ERROR [worker-2] java.lang.IllegalStateException: background cache refresh failed
                    at com.erp.cache.CacheRefresher.sync(CacheRefresher.java:42)
                Caused by: java.io.IOException: disk quota exceeded
                """;
        var negRes = summarize(isolatedThenUnrelated);
        assertTrue(negRes.insufficientEvidence(),
                "Unrelated subsequent timestamped exception must NOT resolve an earlier isolated HTTP 503 symptom:\n" + negRes.summaryText());
        assertTrue(negRes.summaryText().contains("INSUFFICIENT_EVIDENCE_WARNING"));

        // Positive control: continuous single-chain HTTP 503 + business frame + Caused by
        String singleChain = """
                2026-06-01 10:00:00.100 ERROR [http-nio-8080-exec-1] HTTP 503 Service Unavailable upstream=https://pay.example.test/charge
                    at com.erp.payment.PaymentClient.charge(PaymentClient.java:88)
                Caused by: java.net.SocketTimeoutException: read timed out
                """;
        var posRes = summarize(singleChain);
        assertFalse(posRes.insufficientEvidence(),
                "Continuous single-chain HTTP 503 with business frame and Caused by must remain resolved:\n" + posRes.summaryText());
        assertTrue(posRes.summaryText().contains("L1: 2026-06-01 10:00:00.100 ERROR [http-nio-8080-exec-1] HTTP 503"));
        assertTrue(posRes.summaryText().contains("L3: Caused by: java.net.SocketTimeoutException: read timed out"));
    }

    @Test
    void cs011LeadingOversizedGenericChainNeverStarvesReservedOomAnchorInEitherOrder() {
        StringBuilder hugeGeneric = new StringBuilder();
        hugeGeneric.append("java.lang.RuntimeException: outer-generic-failure-context-0000\n");
        hugeGeneric.append("    at com.erp.generic.WorkerA.handle(WorkerA.java:10)\n");
        for (int i = 1; i <= 18; i++) {
            hugeGeneric.append("Caused by: java.lang.IllegalStateException: nested-generic-cause-")
                    .append(String.format("%02d", i))
                    .append("-padding-payload-to-exceed-compact-budget-xxxxxxxxxxxxxxxxxxxxxxxxxxxx\n");
            hugeGeneric.append("    at com.erp.generic.Layer").append(i).append(".exec(Layer").append(i).append(".java:").append(20 + i).append(")\n");
        }

        String shortOom = """
                java.lang.OutOfMemoryError: Java heap space
                    at com.erp.billing.InvoiceBatch.run(InvoiceBatch.java:77)
                """;

        JvmLogCompressor bounded = new JvmLogCompressor(List.of("com.erp."), 1024);

        // Order A: oversized generic nested chain FIRST, blank line, then short standalone OOM + business frame
        String orderA = hugeGeneric + "\n" + shortOom;
        int oomLineA = (int) (hugeGeneric.toString().chars().filter(c -> c == '\n').count() + 2);
        var outA = bounded.compress(orderA, "ev_abcdefghijklmnopqrst", 0, "shield_read_chunk", "shield_search_output");
        assertTrue(outA.summaryText().getBytes(StandardCharsets.UTF_8).length <= 1024,
                "Order A summary must stay <= 1024B:\n" + outA.summaryText());
        assertTrue(outA.summaryText().contains("L" + oomLineA + ": java.lang.OutOfMemoryError: Java heap space"),
                "Order A must preserve exact reserved OOM anchor even after leading oversized generic chain:\n" + outA.summaryText());
        assertTrue(outA.summaryText().contains("com.erp.billing.InvoiceBatch.run(InvoiceBatch.java:77)"),
                "Order A must preserve OOM business frame:\n" + outA.summaryText());
        assertTrue(outA.summaryText().contains("due to summary budget]") || outA.summaryText().contains("due to max_summary_bytes budget]"),
                "Order A must emit explicit budget omission notice:\n" + outA.summaryText());

        // Order B: short standalone OOM + business frame FIRST, blank line, then oversized generic nested chain
        String orderB = shortOom + "\n" + hugeGeneric;
        var outB = bounded.compress(orderB, "ev_abcdefghijklmnopqrst", 0, "shield_read_chunk", "shield_search_output");
        assertTrue(outB.summaryText().getBytes(StandardCharsets.UTF_8).length <= 1024,
                "Order B summary must stay <= 1024B:\n" + outB.summaryText());
        assertTrue(outB.summaryText().contains("L1: java.lang.OutOfMemoryError: Java heap space"),
                "Order B must preserve exact reserved OOM anchor:\n" + outB.summaryText());
        assertTrue(outB.summaryText().contains("com.erp.billing.InvoiceBatch.run(InvoiceBatch.java:77)"),
                "Order B must preserve OOM business frame:\n" + outB.summaryText());
        assertTrue(outB.summaryText().contains("due to summary budget]") || outB.summaryText().contains("due to max_summary_bytes budget]"),
                "Order B must emit explicit budget omission notice:\n" + outB.summaryText());

        // Mixed candidates: GC spikes + leading oversized generic chain + trailing short OOM
        StringBuilder gcMixed = new StringBuilder();
        for (int i = 1; i <= 40; i++) {
            gcMixed.append("[2026-06-01T10:00:").append(String.format("%02d", i % 60))
                    .append(".000+0000][info][gc] GC(").append(i)
                    .append(") Pause Full (G1 Compaction Pause) 900M->800M(1024M) ").append(600 + i).append("ms\n");
        }
        String mixed = gcMixed + "\n" + hugeGeneric + "\n" + shortOom;
        int oomLineMixed = (int) ((gcMixed + "\n" + hugeGeneric + "\n").chars().filter(c -> c == '\n').count() + 1);
        var outMixed = bounded.compress(mixed, "ev_abcdefghijklmnopqrst", 0, "shield_read_chunk", "shield_search_output");
        assertTrue(outMixed.summaryText().getBytes(StandardCharsets.UTF_8).length <= 1024,
                "Mixed summary must stay <= 1024B:\n" + outMixed.summaryText());
        assertTrue(outMixed.summaryText().contains("L" + oomLineMixed + ": java.lang.OutOfMemoryError: Java heap space"),
                "Mixed GC+generic+OOM must preserve exact reserved OOM anchor:\n" + outMixed.summaryText());
    }
}
