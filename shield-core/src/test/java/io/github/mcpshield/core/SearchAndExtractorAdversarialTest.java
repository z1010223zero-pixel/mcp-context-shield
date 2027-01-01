package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class SearchAndExtractorAdversarialTest {
    private final ObjectMapper json = new ObjectMapper();
    private final EvidenceStore store = new EvidenceStore(60, 65536);
    private final JvmLogCompressor compressor = new JvmLogCompressor(List.of("com.erp."));
    private final McpProtocolHandler owner = handler("owner");

    private McpProtocolHandler handler(String session) {
        return new McpProtocolHandler(
                new ShieldConfig(true, false, 1, Set.of(), Set.of("write"), Set.of("logs"),
                        "shield_", 60, 65536, List.of("com.erp."), null),
                new RedactionEngine(), store, compressor, new StatsLogger(null), session, "up");
    }

    private String cache(String text) {
        return store.storeRedacted("owner", "up", "logs", text).handleId();
    }

    private JsonNode search(McpProtocolHandler client, String id, String query, boolean regex,
                            long context, long limit) throws Exception {
        var request = json.createObjectNode().put("jsonrpc", "2.0").put("id", 3).put("method", "tools/call");
        request.putObject("params").put("name", client.getSearchToolName()).putObject("arguments")
                .put("handle_id", id).put("query", query).put("regex", regex)
                .put("context_lines", context).put("max_matches", limit);
        var action = client.onClientMessage(request.toString());
        assertNull(action.forwardToUpstream());
        var response = json.readTree(action.respondToClient());
        assertEquals(3, response.path("id").asInt());
        assertTrue(response.at("/result/content/0/text").isTextual());
        return response.get("result");
    }

    private String success(JsonNode result) {
        assertFalse(result.path("isError").asBoolean());
        return result.at("/content/0/text").asText();
    }

    private void denied(JsonNode result, String status) {
        assertTrue(result.path("isError").asBoolean());
        assertTrue(result.at("/content/0/text").asText().startsWith("[" + status + "]"));
        assertFalse(result.toString().contains("private-marker"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"^(a+)+$", "^(a|b)+$"})
    void regexResourceExhaustionDiscardsPartialHitsAndAllowsRecovery(String query) throws Exception {
        String id = cache("aaa\nprivate-marker\n" + "a".repeat(32000) + "!");
        var result = assertTimeoutPreemptively(Duration.ofSeconds(5),
                () -> search(owner, id, query, true, 1, 3));
        denied(result, "SEARCH_BUDGET_EXCEEDED");
        assertTrue(success(search(owner, id, "private-marker", false, 0, 1)).contains("L2: private-marker"));
    }

    @Test
    void queryValidationDistinguishesLiteralAndRegex() throws Exception {
        String boundary = "x".repeat(EvidenceStore.DEFAULT_MAX_QUERY_LENGTH);
        String id = cache("private-marker [\n" + boundary);
        denied(search(owner, id, "[", true, 0, 1), "INVALID_QUERY");
        assertTrue(success(search(owner, id, "[", false, 0, 1)).contains("L1: private-marker ["));
        for (boolean regex : List.of(false, true)) {
            denied(search(owner, id, boundary + "x", regex, 0, 1), "INVALID_QUERY");
            assertTrue(success(search(owner, id, boundary, regex, 0, 1)).contains("L2: " + boundary));
        }
    }

    @Test
    void foreignSessionCannotSearchEvenWithValidHandle() throws Exception {
        String id = cache("private-marker");
        denied(search(handler("other"), id, "marker", false, 5, 50), "ACCESS_DENIED");
        assertTrue(success(search(owner, id, "mark.r", true, 0, 1)).contains("L1: private-marker"));
    }

    @Test
    void matchAndContextCapsAreIndependentBeforeNarrowing() throws Exception {
        String id = cache("before\n".repeat(6) + "hit\n" + "after\n".repeat(6) + "hit\n".repeat(50));
        String many = success(search(owner, id, "hit", false, Long.MIN_VALUE, 4294967296L));
        assertTrue(many.contains("total_matches=51 returned=50"));
        assertEquals(50, many.lines().filter(l -> l.startsWith("--- Match")).count());
        assertFalse(many.contains("before") || many.contains("after"));
        String one = success(search(owner, id, "hit", false, 2147483648L, -4294967294L));
        assertTrue(one.contains("total_matches=51 returned=1"));
        assertTrue(one.contains("L2: before") && one.contains("L12: after"));
        assertFalse(one.contains("L1: before") || one.contains("L13: after"));
    }

    @Test
    void upstreamSecretsAreUnsearchableEvenBySubstringAndMaskedInContext() throws Exception {
        owner.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
        owner.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"logs","inputSchema":{"type":"object"}}]}}
                """);
        owner.onClientMessage("""
                {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"logs"}}
                """);
        String raw = "password=CanaryAlpha\ntrace-marker\nAuthorization: Bearer CanaryBravo";
        var response = json.createObjectNode().put("jsonrpc", "2.0").put("id", 2);
        response.putObject("result").putArray("content").addObject().put("type", "text").put("text", raw);
        String wire = owner.onUpstreamMessage(response.toString()).respondToClient();
        assertFalse(wire.contains("Canary"));
        String id = json.readTree(wire).at("/result/content/0/text").asText().lines()
                .filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow().substring("handle_id: ".length());
        for (boolean regex : List.of(false, true)) {
            var miss = search(owner, id, regex ? "Can.ry" : "Canary", regex, 1, 5);
            assertTrue(success(miss).contains("total_matches=0 returned=0"));
            var hit = search(owner, id, "trace-marker", regex, 1, 5);
            assertFalse(hit.toString().contains("Canary"));
            String snippet = success(hit);
            assertTrue(snippet.contains("L1: password=[REDACTED"));
            assertTrue(snippet.contains("L2: trace-marker"));
            assertTrue(snippet.contains("L3: Authorization: [REDACTED"));
        }
    }

    private JvmLogCompressor.CompressionOutput compress(String log) {
        var output = compressor.compress(log, "handle", 0, "read_chunk", "search_output");
        assertTrue(output.summaryText().getBytes(StandardCharsets.UTF_8).length <= JvmLogCompressor.DEFAULT_MAX_SUMMARY_BYTES);
        return output;
    }

    private void assertExactLines(String log, String summary) {
        var evidence = summary.lines().toList();
        var lines = log.lines().toList();
        for (int i = 0; i < lines.size(); i++) {
            String anchor = "L" + (i + 1) + ": " + lines.get(i);
            assertTrue(evidence.contains(anchor), anchor);
        }
    }

    @Test
    void deepCauseChainRetainsEveryLevelAndRootFrame() {
        var log = new StringBuilder("java.lang.RuntimeException: outer\n");
        for (int i = 1; i <= 25; i++) {
            log.append("Caused by: java.io.IOException: layer ").append(i).append('\n');
        }
        log.append("    at com.erp.Loader.load(Loader.java:51)");
        var output = compress(log.toString());
        assertTrue(output.hasCausedByChain());
        assertTrue(output.hasBusinessStack());
        assertExactLines(log.toString(), output.summaryText());
    }

    @Test
    void suppressedFailureStaysInBlockWithoutBecomingACause() {
        var output = compress("""
                java.io.IOException: primary
                    at com.erp.Reader.read(Reader.java:9)
                    Suppressed: java.io.IOException: close
                        at com.erp.Reader.close(Reader.java:22)
                """);
        assertFalse(output.hasCausedByChain());
        assertTrue(output.summaryText().contains("L3:     Suppressed: java.io.IOException: close"));
        assertTrue(output.summaryText().contains("[block span: L1-L4]"));
    }

    @Test
    void modularProxyDoesNotCutOffKotlinAndScalaFrames() {
        var output = compress("""
                java.lang.RuntimeException: dispatch
                    at jdk.proxy2/jdk.proxy2.$Proxy42.call(Unknown Source)
                    at com.erp.ServiceKt$run$1.invokeSuspend(Service.kt:17)
                    at com.erp.Worker$.$anonfun$run$1(Worker.scala:28)
                """);
        assertTrue(output.hasBusinessStack());
        assertTrue(output.summaryText().contains("L3:     at com.erp.ServiceKt$run$1.invokeSuspend(Service.kt:17)"));
        assertTrue(output.summaryText().contains("L4:     at com.erp.Worker$.$anonfun$run$1(Worker.scala:28)"));
    }

    @Test
    void duplicateFloodReportsOmissionsAndKeepsLateOom() {
        String duplicate = "java.lang.IllegalStateException: repeated\n    at com.erp.Job.run(Job.java:5)\n";
        var output = compress(duplicate.repeat(1000) + "java.lang.OutOfMemoryError: Java heap space");
        assertEquals(2001, output.totalLines());
        assertTrue(output.summaryText().contains("omitted 992 exception chain(s)"));
        assertTrue(output.summaryText().contains("L2001: java.lang.OutOfMemoryError: Java heap space"));
    }

    @Test
    void julRecordCannotResolveAnEarlierGatewayFailure() {
        var output = compress("""
                2026-01-02 09:00:00,001 INFO log4j2 starting
                2026-01-02T09:00:01.123Z WARN logback HTTP 504
                Jan 2, 2026 9:00:02 AM com.erp.Batch run
                SEVERE: unrelated batch failure
                Caused by: java.io.IOException: local file
                    at com.erp.Batch.run(Batch.java:5)
                """);
        assertTrue(output.insufficientEvidence());
        assertTrue(output.summaryText().contains("time_range: 2026-01-02 09:00:00,001 -> Jan 2, 2026 9:00:02 AM"));
        assertTrue(output.summaryText().contains("L2: 2026-01-02T09:00:01.123Z WARN logback HTTP 504"));
    }

    @Test
    void retryCascadeKeepsGatewayStatusesBackoffAndBreakerTransition() {
        String log = """
                GET /orders HTTP/1.1
                HTTP 502 Bad Gateway retry=1 backoff=100ms
                HTTP 503 Service Unavailable retry=2 backoff=200ms
                HTTP 504 Gateway Timeout circuit-breaker=OPEN
                """;
        var output = compress(log);
        assertTrue(output.hasJvmSignal());
        assertTrue(output.insufficientEvidence());
        assertExactLines(log, output.summaryText());
    }

    @Test
    void ninthStackChainCountsOnceAndPreservesGlobalFlagsAcrossSimpleNestedAndSuppressed() {
        StringBuilder prefix = new StringBuilder();
        for (int n = 1; n <= 8; n++) {
            prefix.append("java.lang.IllegalStateException: generic failure ").append(n).append("\n")
                    .append("    at org.springframework.web.Dispatcher.handle(Dispatcher.java:").append(n).append(")\n")
                    .append("noise separator ").append(n).append("\n");
        }

        // Case A: 9th simple chain (no Caused by, no business frame) -> exactly 1 omitted, flags stay false
        String simpleLog = prefix + """
                java.lang.RuntimeException: ninth simple
                    at org.springframework.web.Dispatcher.handle(Dispatcher.java:99)
                """;
        var simpleOut = compressor.compress(simpleLog, "ev_aaaaaaaaaaaaaaaaaaaa", 0, "shield_read_chunk", "shield_search_output", 8192);
        assertTrue(simpleOut.summaryText().contains("handle_id: ev_aaaaaaaaaaaaaaaaaaaa"));
        assertTrue(simpleOut.summaryText().contains("--- Chain #8 ---"));
        assertFalse(simpleOut.summaryText().contains("--- Chain #9 ---"));
        assertTrue(simpleOut.summaryText().contains("... [omitted 1 exception chain(s) due to summary budget]"), simpleOut.summaryText());
        assertFalse(simpleOut.hasCausedByChain());
        assertFalse(simpleOut.hasBusinessStack());
        assertTrue(simpleOut.summaryText().contains("L1: java.lang.IllegalStateException: generic failure 1"));
        assertTrue(simpleOut.summaryText().contains("L22: java.lang.IllegalStateException: generic failure 8"));

        // Case B: 9th nested Caused-by chain with business frame -> still counts as exactly 1 omitted chain, sets global flags
        String nestedLog = prefix + """
                java.lang.RuntimeException: ninth outer
                    at org.springframework.web.Dispatcher.handle(Dispatcher.java:90)
                Caused by: java.sql.SQLException: ninth mid cause
                    at com.erp.order.LedgerService.commit(LedgerService.java:42)
                Caused by: java.net.SocketTimeoutException: ninth root cause
                    at java.base/java.net.SocketInputStream.read(SocketInputStream.java:10)
                """;
        var nestedOut = compressor.compress(nestedLog, "ev_bbbbbbbbbbbbbbbbbbbb", 0, "shield_read_chunk", "shield_search_output", 8192);
        assertTrue(nestedOut.summaryText().contains("handle_id: ev_bbbbbbbbbbbbbbbbbbbb"));
        assertTrue(nestedOut.summaryText().contains("--- Chain #8 ---"));
        assertFalse(nestedOut.summaryText().contains("--- Chain #9 ---"));
        assertTrue(nestedOut.summaryText().contains("... [omitted 1 exception chain(s) due to summary budget]"), nestedOut.summaryText());
        assertTrue(nestedOut.hasCausedByChain());
        assertTrue(nestedOut.hasBusinessStack());
        assertTrue(nestedOut.summaryText().contains("has_caused_by_chain=true"));
        assertTrue(nestedOut.summaryText().contains("has_business_stack=true"));
        assertTrue(nestedOut.summaryText().contains("L1: java.lang.IllegalStateException: generic failure 1"));
        assertTrue(nestedOut.summaryText().contains("L22: java.lang.IllegalStateException: generic failure 8"));

        // Case C: 9th suppressed-only chain -> counts as exactly 1 omitted chain, does NOT set has_caused_by_chain=true
        String suppressedLog = prefix + """
                java.lang.RuntimeException: ninth suppressed outer
                    at org.springframework.web.Dispatcher.handle(Dispatcher.java:91)
                \tSuppressed: java.io.IOException: close failed
                \t    at org.springframework.web.Dispatcher.close(Dispatcher.java:92)
                """;
        var suppressedOut = compressor.compress(suppressedLog, "ev_cccccccccccccccccccc", 0, "shield_read_chunk", "shield_search_output", 8192);
        assertTrue(suppressedOut.summaryText().contains("handle_id: ev_cccccccccccccccccccc"));
        assertTrue(suppressedOut.summaryText().contains("--- Chain #8 ---"));
        assertFalse(suppressedOut.summaryText().contains("--- Chain #9 ---"));
        assertTrue(suppressedOut.summaryText().contains("... [omitted 1 exception chain(s) due to summary budget]"), suppressedOut.summaryText());
        assertFalse(suppressedOut.hasCausedByChain());
        assertFalse(suppressedOut.hasBusinessStack());
        assertTrue(suppressedOut.summaryText().contains("L1: java.lang.IllegalStateException: generic failure 1"));
        assertTrue(suppressedOut.summaryText().contains("L22: java.lang.IllegalStateException: generic failure 8"));
    }
}
