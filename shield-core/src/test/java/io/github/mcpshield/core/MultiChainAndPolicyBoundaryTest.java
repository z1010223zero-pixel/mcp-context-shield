package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class MultiChainAndPolicyBoundaryTest {
    private static final String PREFIX = """
            java.lang.IllegalStateException: unrelated
                at java.util.List.get(List.java:1)
            separator
            """.repeat(11);
    private static final String OUTER = """
            java.lang.RuntimeException: request failed
                at java.util.List.get(List.java:2)
            """;

    private String twelfthChain(String tail) {
        var out = new JvmLogCompressor(List.of("com.erp.")).compress(
                PREFIX + tail, "ev_test", 0, "shield_read_chunk", "shield_search_output", 8192);
        String summary = out.summaryText();
        assertTrue(summary.contains("--- Chain #8 ---"), summary);
        assertFalse(summary.contains("--- Chain #9 ---"), summary);
        assertTrue(summary.contains("[omitted 4 exception chain(s) due to summary budget]"), summary);
        assertTrue(out.hasCausedByChain(), summary);
        assertTrue(out.hasBusinessStack(), summary);
        assertTrue(out.hasJvmSignal(), summary);
        return summary;
    }

    @Test
    void omittedNestedSpanIncludesSuppressedAndElidedFrames() {
        twelfthChain(OUTER + """
                    Suppressed: java.io.IOException: close
                        at java.io.Reader.close(Reader.java:12)
                Caused by: java.lang.IllegalArgumentException: invalid
                    at com.erp.Job.run(Job.java:42)
                    ... 2 more
                Caused by: java.lang.StackOverflowError
                    at java.util.List.get(List.java:3)
                """);
    }

    @Test
    void lateOomRetainsOriginalLine() {
        String summary = twelfthChain(OUTER + """
                Caused by: java.lang.OutOfMemoryError: Java heap space
                    at com.erp.Job.run(Job.java:42)
                """);
        assertTrue(summary.contains("L36: Caused by: java.lang.OutOfMemoryError: Java heap space"), summary);
    }

    @Test
    void lateDownstreamSignalIsItselfTheFirstCause() {
        String summary = twelfthChain(OUTER + """
                Caused by: org.springframework.web.client.HttpServerErrorException: HTTP 503
                    at com.erp.Client.fetch(Client.java:42)
                """);
        assertTrue(summary.contains("L36: Caused by: org.springframework.web.client.HttpServerErrorException: HTTP 503"), summary);
        assertTrue(summary.contains("L37:     at com.erp.Client.fetch"), summary);
    }

    @Test
    void firstDownstreamCauseResolvesEventWithoutBusinessFrame() {
        var out = new JvmLogCompressor(List.of("com.erp.")).compress(
                PREFIX + OUTER + "Caused by: java.net.SocketTimeoutException: read timed out\n",
                "ev_test", 0, "shield_read_chunk", "shield_search_output", 8192);
        assertTrue(out.hasCausedByChain(), out.summaryText());
        assertFalse(out.hasBusinessStack());
        assertFalse(out.insufficientEvidence(), out.summaryText());
    }

    @Test
    void lateStartupFailureKeepsBeanAndRootCause() {
        String summary = twelfthChain("""
                org.springframework.beans.factory.BeanCreationException: Error creating bean 'jobs'
                    at com.erp.Factory.create(Factory.java:42)
                Caused by: java.lang.OutOfMemoryError: Metaspace
                    at java.util.List.get(List.java:3)
                """);
        assertTrue(summary.contains("L34: org.springframework.beans.factory.BeanCreationException"), summary);
        assertTrue(summary.contains("L36: Caused by: java.lang.OutOfMemoryError: Metaspace"), summary);
    }

    @Test
    void deadlockAfterLateChainKeepsCycleEvidence() {
        String summary = twelfthChain(OUTER + """
                Caused by: java.lang.IllegalStateException: locked
                    at com.erp.Job.run(Job.java:42)
                Found one Java-level deadlock:
                "first":
                  waiting to lock <0xaa>
                  which is held by "second"
                "second":
                  waiting to lock <0xbb>
                  which is held by "first"
                """);
        assertTrue(summary.contains("has_lock_contention=true"), summary);
        assertTrue(summary.contains("L38: Found one Java-level deadlock:"), summary);
        assertTrue(summary.contains("L43:   waiting to lock <0xbb>"), summary);
    }

    private static final String COMPRESS = "logs.[ab]+";
    private static final String PASSTHROUGH = "logsXabba";
    private static final ObjectMapper JSON = new ObjectMapper();
    private final EvidenceStore store = new EvidenceStore(60, 1024 * 1024);
    @TempDir Path dir;

    private JsonNode call(String name, ObjectNode result, int budget, boolean failClosed) throws Exception {
        Path yaml = Files.writeString(dir.resolve("policy.yml"), """
                executeAllowlist: ['logs.[ab]+', 'logsXabba', 'raw($)|.*']
                compressAllowlist: ['logs.[ab]+']
                thresholdBytes: 512
                maxSummaryBytes: %d
                failClosedOnUnsupportedContent: %s
                """.formatted(budget, failClosed));
        ShieldConfig config = ShieldConfig.loadYaml(yaml);
        var handler = new McpProtocolHandler(config, new RedactionEngine(), store,
                new JvmLogCompressor(config.businessPackagePrefixes()), new StatsLogger(null), "s", "u");
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}
                """);
        handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"%s","inputSchema":{"type":"object"}}]}}
                """.formatted(name));
        assertNotNull(handler.onClientMessage("""
                {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"%s","arguments":{}}}
                """.formatted(name)).forwardToUpstream());
        ObjectNode response = JSON.createObjectNode().put("jsonrpc", "2.0").put("id", 2);
        response.set("result", result);
        return JSON.readTree(handler.onUpstreamMessage(response.toString()).respondToClient());
    }

    private ObjectNode textResult(String text) {
        ObjectNode result = JSON.createObjectNode();
        result.putArray("content").addObject().put("type", "text").put("text", text);
        return result;
    }

    @ParameterizedTest
    @ValueSource(strings = {PASSTHROUGH, "raw($)|.*"})
    void passthroughUsesLiteralNames(String name) throws Exception {
        var result = textResult(PREFIX);
        assertEquals(result, call(name, result, 1024, true).get("result"));
        assertEquals(0, store.currentBytes());
    }

    @ParameterizedTest
    @ValueSource(ints = {511, 512, 513})
    void thresholdUsesUtf8BytesAndIsInclusive(int size) throws Exception {
        String text = "界".repeat(170) + "x".repeat(size - 510);
        String output = call(COMPRESS, textResult(text), 1024, false).at("/result/content/0/text").asText();
        if (size <= 512) {
            assertEquals(text, output);
            assertEquals(0, store.currentBytes());
        } else {
            assertTrue(output.startsWith("[MCP-SHIELD JVM EVIDENCE SUMMARY]"), output);
            assertEquals(size, store.currentBytes());
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {511, 512, 513, 1024})
    void literalCompressionToolHonorsUtf8SummaryBudget(int requested) throws Exception {
        String text = ("java.lang.RuntimeException: " + "界".repeat(150) + "\n    at com.erp.Job.run(Job.java:42)\n").repeat(12);
        String summary = call(COMPRESS, textResult(text), requested, false).at("/result/content/0/text").asText();
        assertTrue(summary.contains("handle_id: ev_"), summary);
        assertTrue(summary.getBytes(UTF_8).length <= Math.max(512, requested), summary);
        assertFalse(summary.contains("\uFFFD"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"image", "mixed", "error"})
    void unsupportedResultsPassThroughOrFailClosedWithoutCaching(String kind) throws Exception {
        ObjectNode result = textResult(PREFIX);
        if (kind.equals("error")) {
            result.put("isError", true);
        } else {
            var content = result.withArray("content");
            if (kind.equals("image")) content.removeAll();
            content.addObject().put("type", "image").put("mimeType", "image/png").put("data", "AAAA");
        }
        assertEquals(result, call(COMPRESS, result, 1024, false).get("result"));
        assertEquals(-32010, call(COMPRESS, result, 1024, true).at("/error/code").asInt());
        assertEquals(0, store.currentBytes());
    }
}
