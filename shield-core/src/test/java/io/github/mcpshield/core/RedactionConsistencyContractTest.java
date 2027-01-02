package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies unified display-control normalization, redaction consistency, physical line-anchor parity,
 * and statistics semantics across all output surfaces: compressed summary, EvidenceStore cache,
 * shield_read_chunk, shield_search_output, small/below-threshold results, non-compressible passthrough,
 * JSON-RPC error/_meta, and StreamingLineRedactor (CS-021).
 */
class RedactionConsistencyContractTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Pattern HANDLE_RE = Pattern.compile("handle_id:\\s*(ev_[a-p]{20})");
    private static final Pattern REDACTIONS_RE = Pattern.compile("redactions_applied=(\\d+)");
    private static final Pattern RAW_CONTROLS = Pattern.compile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\x9f]");

    @TempDir
    Path tempDir;

    private ShieldConfig newConfig(Path statsFile, int thresholdBytes, boolean strictMode) {
        return new ShieldConfig(
                strictMode,
                false,
                thresholdBytes,
                Set.of("fetch_log", "fetch_meta"),
                Set.of(),
                Set.of("fetch_log"),
                "shield_",
                300L,
                10 * 1024 * 1024L,
                List.of("com.example.demo."),
                statsFile.toString(),
                4096
        );
    }

    private void discoverTools(McpProtocolHandler handler) throws Exception {
        var req = handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        assertNotNull(req.forwardToUpstream());
        var resp = handler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":["
                        + "{\"name\":\"fetch_log\",\"description\":\"log tool\"},"
                        + "{\"name\":\"fetch_meta\",\"description\":\"passthrough tool\"}"
                        + "]}}");
        assertNotNull(resp.respondToClient());
    }

    private String callTool(McpProtocolHandler handler, int id, String toolName, String rawText) throws Exception {
        var req = handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":" + id
                + ",\"method\":\"tools/call\",\"params\":{\"name\":\"" + toolName + "\",\"arguments\":{}}}");
        assertNotNull(req.forwardToUpstream());
        String respJson = JSON.writeValueAsString(JSON.createObjectNode()
                .put("jsonrpc", "2.0")
                .put("id", id)
                .set("result", JSON.createObjectNode()
                        .set("content", JSON.createArrayNode()
                                .add(JSON.createObjectNode().put("type", "text").put("text", rawText)))));
        var out = handler.onUpstreamMessage(respJson);
        assertNotNull(out.respondToClient());
        return JSON.readTree(out.respondToClient())
                .path("result").path("content").get(0).path("text").asText();
    }

    private String callVirtualTool(McpProtocolHandler handler, int id, String toolName, String argsJson) throws Exception {
        var out = handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":" + id
                + ",\"method\":\"tools/call\",\"params\":{\"name\":\"" + toolName + "\",\"arguments\":" + argsJson + "}}");
        assertNotNull(out.respondToClient());
        return JSON.readTree(out.respondToClient())
                .path("result").path("content").get(0).path("text").asText();
    }

    @Test
    void compressedProtocolChainSharesUnifiedRedactionLineAnchorsAndStats() throws Exception {
        Path statsFile = tempDir.resolve("stats-chain.jsonl");
        ShieldConfig cfg = newConfig(statsFile, 256, true);
        RedactionEngine redactor = new RedactionEngine();
        EvidenceStore store = new EvidenceStore(cfg.cacheTtlSeconds(), cfg.cacheMaxBytes());
        JvmLogCompressor compressor = new JvmLogCompressor(cfg.businessPackagePrefixes(), cfg.maxSummaryBytes());
        StatsLogger stats = new StatsLogger(statsFile);
        McpProtocolHandler handler = new McpProtocolHandler(cfg, redactor, store, compressor, stats, "sess-cs021", "up-cs021");

        discoverTools(handler);

        // Synthetic placeholders only (zero real credentials), obfuscated with ANSI CSI, 8-bit CSI, NUL, and VT.
        String secretAlpha = "SYNTH_ALPHA_PLACEHOLDER_9911";
        String secretBeta = "SYNTH_BETA_PLACEHOLDER_8822";
        String secretGamma = "SYNTH_GAMMA_PLACEHOLDER_7733";
        StringBuilder log = new StringBuilder();
        log.append("2027-01-02 10:00:01 INFO  booting worker pass\u001b[31mword=").append(secretAlpha).append("\r\n");
        log.append("2027-01-02 10:00:02 WARN  Author\u0000ization: Bearer ").append(secretBeta).append("\n");
        log.append("2027-01-02 10:00:03 WARN  GET /api/v1/export?tok\u009b32men=").append(secretGamma).append("\n");
        for (int i = 4; i <= 18; i++) {
            log.append("2027-01-02 10:00:").append(String.format("%02d", i))
                    .append(" INFO  routine checkpoint filler line ").append(i).append(" padding-text-for-threshold\n");
        }
        // Line 19 & 20: deterministic OOM + business stack anchor with display controls.
        log.append("2027-01-02 10:00:19 ERROR \u001b[31mjava.lang.OutOfMemoryError: Java heap space\u001b[0m pass\u000bword=")
                .append(secretAlpha).append("\n");
        log.append("    at com.example.demo.OrderBatch.execute(OrderBatch.java:142)\n");

        String summary = callTool(handler, 2, "fetch_log", log.toString());
        assertFalse(summary.contains(secretAlpha), summary);
        assertFalse(summary.contains(secretBeta), summary);
        assertFalse(summary.contains(secretGamma), summary);
        assertFalse(RAW_CONTROLS.matcher(summary).find(), "summary must contain no raw control chars: " + summary);
        assertTrue(summary.contains("total_lines=21"), summary);
        assertTrue(summary.contains("L19"), summary);
        assertTrue(summary.contains("OrderBatch.java:142"), summary);

        Matcher handleMatcher = HANDLE_RE.matcher(summary);
        assertTrue(handleMatcher.find(), "missing handle_id in summary: " + summary);
        String handleId = handleMatcher.group(1);

        Matcher redactionsMatcher = REDACTIONS_RE.matcher(summary);
        assertTrue(redactionsMatcher.find(), "missing redactions_applied in summary: " + summary);
        int summaryRedactions = Integer.parseInt(redactionsMatcher.group(1));
        assertTrue(summaryRedactions >= 4, "expected all 4 obfuscated synthetic secrets redacted, got " + summaryRedactions);

        // Read entire cached evidence via shield_read_chunk: must match line count, L19 anchor, and unified redaction.
        String chunk = callVirtualTool(handler, 3, "shield_read_chunk",
                "{\"handle_id\":\"" + handleId + "\",\"start_line\":1,\"limit\":50}");
        assertTrue(chunk.contains("lines=L1-L21 of 21"), chunk);
        assertTrue(chunk.contains("L19: 2027-01-02 10:00:19 ERROR java.lang.OutOfMemoryError: Java heap space"), chunk);
        assertTrue(chunk.contains("L20:     at com.example.demo.OrderBatch.execute(OrderBatch.java:142)"), chunk);
        assertFalse(chunk.contains(secretAlpha), chunk);
        assertFalse(chunk.contains(secretBeta), chunk);
        assertFalse(chunk.contains(secretGamma), chunk);
        assertFalse(RAW_CONTROLS.matcher(chunk).find(), "read_chunk must contain no raw control chars: " + chunk);
        assertTrue(chunk.contains("[REDACTED:"), chunk);

        // Search cached evidence via shield_search_output: must locate L19 and never leak obfuscated secrets.
        String searchAnchor = callVirtualTool(handler, 4, "shield_search_output",
                "{\"handle_id\":\"" + handleId + "\",\"query\":\"OutOfMemoryError\",\"context_lines\":1}");
        assertTrue(searchAnchor.contains("Match at L19"), searchAnchor);
        assertFalse(searchAnchor.contains(secretAlpha), searchAnchor);
        assertFalse(RAW_CONTROLS.matcher(searchAnchor).find(), "search_output must contain no raw control chars");

        String searchRedacted = callVirtualTool(handler, 5, "shield_search_output",
                "{\"handle_id\":\"" + handleId + "\",\"query\":\"[REDACTED:\",\"context_lines\":0}");
        assertTrue(searchRedacted.contains("Match at L1"), searchRedacted);
        assertTrue(searchRedacted.contains("Match at L2"), searchRedacted);
        assertTrue(searchRedacted.contains("Match at L3"), searchRedacted);
        assertTrue(searchRedacted.contains("Match at L19"), searchRedacted);
        assertFalse(searchRedacted.contains(secretAlpha), searchRedacted);
        assertFalse(searchRedacted.contains(secretBeta), searchRedacted);
        assertFalse(searchRedacted.contains(secretGamma), searchRedacted);

        // Verify stats.jsonl semantics: COMPRESSED row matches summaryRedactions, virtual reads/searches report 0.
        List<JsonNode> rows = Files.readAllLines(statsFile).stream().map(line -> {
            try {
                return JSON.readTree(line);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }).toList();
        JsonNode compressedRow = rows.stream().filter(r -> "COMPRESSED".equals(r.path("action").asText())).findFirst().orElseThrow();
        assertEquals(summaryRedactions, compressedRow.path("redactions").asInt(),
                "stats.jsonl COMPRESSED redactions must match summary redactions_applied");
        assertTrue(rows.stream()
                .filter(r -> r.path("action").asText().startsWith("VIRTUAL_"))
                .allMatch(r -> r.path("redactions").asInt() == 0),
                "cached evidence must already be uniformly redacted so virtual read/search need 0 extra redactions");
    }

    @Test
    void smallResultsPassthroughErrorAndMetaStripControlsAndRedactConsistently() throws Exception {
        String synthVal = "SYNTH_SMALL_MARKER_5544";
        String synthKeySecret = "SYNTH_META_MARKER_6655";
        String payload = "line1 pass\u001b[31mword=" + synthVal + "\nline2 Author\u0000ization: Bearer " + synthVal;

        for (boolean strict : List.of(true, false)) {
            Path statsFile = tempDir.resolve("stats-small-" + strict + ".jsonl");
            ShieldConfig cfg = newConfig(statsFile, 4096, strict);
            McpProtocolHandler handler = new McpProtocolHandler(
                    cfg, new RedactionEngine(), new EvidenceStore(300L, 1024 * 1024L),
                    new JvmLogCompressor(cfg.businessPackagePrefixes(), cfg.maxSummaryBytes()),
                    new StatsLogger(statsFile), "sess-small-" + strict, "up-small"
            );
            discoverTools(handler);

            String smallText = callTool(handler, 2, "fetch_log", payload);
            assertFalse(smallText.contains(synthVal), "strict=" + strict + " leaked: " + smallText);
            assertFalse(RAW_CONTROLS.matcher(smallText).find(), "strict=" + strict + " kept controls: " + smallText);
            assertEquals(2, EvidenceStore.splitPhysicalLines(smallText, false).length);
            assertTrue(smallText.contains("[REDACTED:"), smallText);

            JsonNode row = JSON.readTree(Files.readAllLines(statsFile).get(0));
            assertEquals("PASSTHROUGH_BELOW_THRESHOLD", row.path("action").asText());
            assertEquals(new RedactionEngine().redactLogText(payload).redactionCount(), row.path("redactions").asInt());
        }

        // Strict non-compressible passthrough + JSON-RPC error + obfuscated JSON key in _meta.
        Path statsFile = tempDir.resolve("stats-strict-meta.jsonl");
        ShieldConfig cfg = newConfig(statsFile, 4096, true);
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, new RedactionEngine(), new EvidenceStore(300L, 1024 * 1024L),
                new JvmLogCompressor(cfg.businessPackagePrefixes(), cfg.maxSummaryBytes()),
                new StatsLogger(statsFile), "sess-meta", "up-meta"
        );
        discoverTools(handler);

        String passthroughText = callTool(handler, 2, "fetch_meta", "pass\u001b[31mword=" + synthVal);
        assertFalse(passthroughText.contains(synthVal), passthroughText);
        assertFalse(RAW_CONTROLS.matcher(passthroughText).find(), passthroughText);

        // JSON-RPC error with ANSI-obfuscated sensitive key inside error.data and _meta.
        var req3 = handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_meta\",\"arguments\":{}}}");
        assertNotNull(req3.forwardToUpstream());
        var errResp = handler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"error\":{\"code\":-32000,\"message\":\"fail pass\\u001b[31mword=" + synthVal
                        + "\",\"data\":{\"pass\\u0000word\":\"" + synthKeySecret + "\"}}}");
        String errWire = errResp.respondToClient();
        assertNotNull(errWire);
        assertFalse(errWire.contains(synthVal), errWire);
        assertFalse(errWire.contains(synthKeySecret), errWire);
        assertTrue(errWire.contains("[REDACTED:JSON_SECRET_FIELD]"), errWire);
    }

    @Test
    void benignDisplayControlsAreStrippedWithoutInflatingRedactionStats() throws Exception {
        Path statsFile = tempDir.resolve("stats-benign.jsonl");
        ShieldConfig cfg = newConfig(statsFile, 200, true);
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, new RedactionEngine(), new EvidenceStore(300L, 1024 * 1024L),
                new JvmLogCompressor(cfg.businessPackagePrefixes(), cfg.maxSummaryBytes()),
                new StatsLogger(statsFile), "sess-benign", "up-benign"
        );
        discoverTools(handler);

        // Small benign ANSI text
        String small = callTool(handler, 2, "fetch_log", "\u001b[32mINFO\u001b[0m healthy startup\nline2 ok");
        assertEquals("INFO healthy startup\nline2 ok", small);
        assertFalse(RAW_CONTROLS.matcher(small).find());

        // Large benign ANSI text
        StringBuilder large = new StringBuilder();
        for (int i = 1; i <= 12; i++) {
            large.append("\u001b[32mINFO\u001b[0m benign diagnostic line ").append(i).append(" padding-filler-text\n");
        }
        String summary = callTool(handler, 3, "fetch_log", large.toString());
        assertFalse(RAW_CONTROLS.matcher(summary).find(), summary);
        assertTrue(summary.contains("redactions_applied=0"), summary);

        Matcher hm = HANDLE_RE.matcher(summary);
        assertTrue(hm.find(), summary);
        String chunk = callVirtualTool(handler, 4, "shield_read_chunk",
                "{\"handle_id\":\"" + hm.group(1) + "\",\"start_line\":1,\"limit\":20}");
        assertFalse(RAW_CONTROLS.matcher(chunk).find(), chunk);
        assertTrue(chunk.contains("L1: INFO benign diagnostic line 1"), chunk);

        List<JsonNode> rows = Files.readAllLines(statsFile).stream().map(line -> {
            try {
                return JSON.readTree(line);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }).toList();
        assertTrue(rows.stream().allMatch(r -> r.path("redactions").asInt() == 0),
                "benign display controls must never inflate redactions in stats.jsonl: " + rows);
    }

    @Test
    void streamingLineRedactorMatchesDisplayControlNormalization() {
        var stream = new RedactionEngine().newStreamingLineRedactor();
        String single = stream.redactStreamLine("stderr pass\u001b[31mword=SYNTH_STDERR_VAL_1122");
        assertFalse(single.contains("SYNTH_STDERR_VAL_1122"), single);
        assertFalse(RAW_CONTROLS.matcher(single).find(), single);
        assertTrue(single.contains("[REDACTED:"), single);

        String pem1 = stream.redactStreamLine("-----BEGIN\u001b[31m PRIVATE KEY-----");
        String pem2 = stream.redactStreamLine("SYNTH_PEM_BODY_LINE_3344");
        String pem3 = stream.redactStreamLine("-----END\u0000 PRIVATE KEY-----");
        assertEquals("[REDACTED:PRIVATE_KEY:LINE_1]", pem1);
        assertEquals("[REDACTED:PRIVATE_KEY:LINE_2]", pem2);
        assertEquals("[REDACTED:PRIVATE_KEY:LINE_3]", pem3);
    }
}
