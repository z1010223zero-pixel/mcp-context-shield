package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class ProtocolAndSecurityTest {

    private final ObjectMapper mapper = new ObjectMapper();

    private ShieldConfig strictConfig(Path statsPath, Set<String> compressAllow, boolean failClosed) {
        return new ShieldConfig(
                true,
                failClosed,
                512,
                Set.of(),
                Set.of("dangerous_write"),
                compressAllow,
                "shield_",
                60L,
                1024 * 1024L,
                List.of("com.erp."),
                statsPath != null ? statsPath.toString() : null
        );
    }

    @Test
    void classicAndModernSameVersionPassthroughNoCrossTranslation() throws Exception {
        // Classic 2025-11-25
        McpProtocolHandler classic = new McpProtocolHandler(
                strictConfig(null, Set.of("get_logs"), false),
                new RedactionEngine(), new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(null), "s1", "u1"
        );
        String initReq = """
                {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}
                """.trim();
        McpProtocolHandler.Action a1 = classic.onClientMessage(initReq);
        assertEquals(initReq, a1.forwardToUpstream());
        String initResp = """
                {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{}}}
                """.trim();
        assertEquals(initResp, classic.onUpstreamMessage(initResp).respondToClient());
        assertEquals("2025-11-25", classic.getDetectedProtocol());

        // Modern 2026-07-28
        McpProtocolHandler modern = new McpProtocolHandler(
                strictConfig(null, Set.of("get_logs"), false),
                new RedactionEngine(), new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(null), "s2", "u1"
        );
        String discReq = """
                {"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"protocolVersion":"2026-07-28"}}}
                """.trim();
        assertEquals(discReq, modern.onClientMessage(discReq).forwardToUpstream());
        String discResp = """
                {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{}}}
                """.trim();
        assertEquals(discResp, modern.onUpstreamMessage(discResp).respondToClient());
        assertEquals("2026-07-28", modern.getDetectedProtocol());
    }

    @Test
    void modernUndiscoveredToolMustNotBeCompressed() throws Exception {
        McpProtocolHandler handler = new McpProtocolHandler(
                strictConfig(null, Set.of("get_logs"), false),
                new RedactionEngine(), new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(null), "s1", "u1"
        );
        // Client calls tools/call directly WITHOUT prior tools/list
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"get_logs","arguments":{},"_meta":{"protocolVersion":"2026-07-28"}}}
                """.trim());
        String bigPayload = "INFO line\n".repeat(200);
        String upResp = mapper.writeValueAsString(mapper.createObjectNode()
                .put("jsonrpc", "2.0").put("id", 10)
                .set("result", mapper.createObjectNode()
                        .set("content", mapper.createArrayNode()
                                .add(mapper.createObjectNode().put("type", "text").put("text", bigPayload)))));
        JsonNode out = mapper.readTree(handler.onUpstreamMessage(upResp).respondToClient());
        // Must NOT be compressed because tool declaration (outputSchema?) was never observed!
        String outText = out.path("result").path("content").get(0).path("text").asText();
        assertFalse(outText.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        assertEquals(bigPayload, outText);
    }

    @Test
    void classicBidirectionalSameIdNoCollisionAndOutOfOrderResponses() throws Exception {
        McpProtocolHandler handler = new McpProtocolHandler(
                strictConfig(null, Set.of("get_logs"), false),
                new RedactionEngine(), new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(null), "s1", "u1"
        );
        // Client sends id=1 and id=2 concurrently
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}
                """.trim());
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_logs","arguments":{}}}
                """.trim());

        // Server ALSO sends a server-initiated request with id=1 (roots/list)
        String srvReq = """
                {"jsonrpc":"2.0","id":1,"method":"roots/list","params":{}}
                """.trim();
        assertEquals(srvReq, handler.onUpstreamMessage(srvReq).respondToClient());

        // Client replies to server's id=1 -> must go to upstream and NOT remove client's pending id=1!
        String cliReplyToSrv = """
                {"jsonrpc":"2.0","id":1,"result":{"roots":[]}}
                """.trim();
        assertEquals(cliReplyToSrv, handler.onClientMessage(cliReplyToSrv).forwardToUpstream());
        assertTrue(handler.pendingClientIds().contains("n:1"));

        // Server replies out-of-order: id=2 first, then id=1 (tools/list)
        String resp2 = """
                {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"small ok"}]}}
                """.trim();
        JsonNode out2 = mapper.readTree(handler.onUpstreamMessage(resp2).respondToClient());
        assertEquals(2, out2.get("id").asInt());

        String resp1 = """
                {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"get_logs","inputSchema":{"type":"object"}}]}}
                """.trim();
        JsonNode out1 = mapper.readTree(handler.onUpstreamMessage(resp1).respondToClient());
        assertEquals(1, out1.get("id").asInt());
        assertEquals(3, out1.path("result").path("tools").size()); // get_logs + 2 virtual tools
    }

    @Test
    void multiPageToolsListAndVirtualToolNameCollisionAvoidance() throws Exception {
        McpProtocolHandler handler = new McpProtocolHandler(
                strictConfig(null, Set.of("get_logs"), false),
                new RedactionEngine(), new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(null), "s1", "u1"
        );
        // Page 1 has nextCursor AND a colliding tool name "shield_read_chunk"
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}
                """.trim());
        String page1 = """
                {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"shield_read_chunk","inputSchema":{"type":"object"}}],"nextCursor":"p2"}}
                """.trim();
        JsonNode out1 = mapper.readTree(handler.onUpstreamMessage(page1).respondToClient());
        assertEquals(1, out1.path("result").path("tools").size()); // Not injected yet on non-final page

        // Page 2 (final)
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"p2"}}
                """.trim());
        String page2 = """
                {"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"get_logs","inputSchema":{"type":"object"}}]}}
                """.trim();
        JsonNode out2 = mapper.readTree(handler.onUpstreamMessage(page2).respondToClient());
        assertEquals(3, out2.path("result").path("tools").size());
        assertNotEquals("shield_read_chunk", handler.getReadChunkToolName());
        assertTrue(handler.getReadChunkToolName().startsWith("mcp_shield_v1_"));
    }

    @Test
    void contractChecksRejectOutputSchemaStructuredContentExtraMetaAndNonCompleted() throws Exception {
        McpProtocolHandler handler = new McpProtocolHandler(
                strictConfig(null, Set.of("t_schema", "t_plain"), true),
                new RedactionEngine(), new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(null), "s1", "u1"
        );
        // Register tools via tools/list
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}
                """.trim());
        handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":1,"result":{"tools":[
                  {"name":"t_schema","inputSchema":{"type":"object"},"outputSchema":{"type":"object"}},
                  {"name":"t_plain","inputSchema":{"type":"object"}}
                ]}}
                """.trim());

        String big = "INFO line\n".repeat(120);

        // 1. Tool with declared outputSchema -> fail-closed in strict failClosed mode
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"t_schema","arguments":{}}}
                """.trim());
        JsonNode r2 = mapper.readTree(handler.onUpstreamMessage(
                """
                {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"%s"}]}}
                """.formatted(big.replace("\n", "\\n"))).respondToClient());
        assertTrue(r2.has("error"));
        assertEquals(-32010, r2.path("error").path("code").asInt());

        // 2. Single text block with extra annotations metadata -> rejected in failClosed mode
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"t_plain","arguments":{}}}
                """.trim());
        JsonNode r3 = mapper.readTree(handler.onUpstreamMessage(
                """
                {"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"%s","annotations":{"audience":["user"]}}]}}
                """.formatted(big.replace("\n", "\\n"))).respondToClient());
        assertTrue(r3.has("error"));

        // 3. Modern non-completed status (input_required) -> passthrough, never compressed
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"t_plain","arguments":{}}}
                """.trim());
        JsonNode r4 = mapper.readTree(handler.onUpstreamMessage(
                """
                {"jsonrpc":"2.0","id":4,"result":{"status":"input_required","content":[{"type":"text","text":"need confirm"}]}}
                """).respondToClient());
        assertEquals("input_required", r4.path("result").path("status").asText());
    }

    @Test
    void multilineRedactionPreservesExactOriginalLineNumbersAndEgressScrubsAllPaths(@TempDir Path tmp) throws Exception {
        Path statsFile = tmp.resolve("stats.jsonl");
        EvidenceStore store = new EvidenceStore(60, 1024 * 1024);
        McpProtocolHandler handler = new McpProtocolHandler(
                strictConfig(statsFile, Set.of("get_logs"), false),
                new RedactionEngine(), store,
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(statsFile), "sessA", "up1"
        );
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}
                """.trim());
        handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"get_logs","inputSchema":{"type":"object"}}]}}
                """.trim());

        // Small response (< thresholdBytes) in strictMode MUST still be redacted!
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_logs","arguments":{}}}
                """.trim());
        JsonNode smallOut = mapper.readTree(handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"Authorization: Bearer secret_token_123456789012345"}],"_meta":{"trace":"password=MySecret999"}}}
                """).respondToClient());
        String smallText = smallOut.path("result").path("content").get(0).path("text").asText();
        assertFalse(smallText.contains("secret_token_123456789012345"));
        assertFalse(smallOut.path("result").path("_meta").path("trace").asText().contains("MySecret999"));

        // Error response egress redaction (error.message + error.data)
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_logs","arguments":{}}}
                """.trim());
        JsonNode errOut = mapper.readTree(handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":3,"error":{"code":-32000,"message":"DB failed jdbc:postgresql://admin:TopSecretPass@10.0.0.1/erp","data":{"token":"ghp_1234567890abcdefghijklmno"}}}
                """).respondToClient());
        assertFalse(errOut.toString().contains("TopSecretPass"));
        assertFalse(errOut.toString().contains("ghp_1234567890abcdefghijklmno"));

        // Multi-line PEM private key at lines 4..8, root cause at line 25 -> line 25 MUST stay L25 after redaction!
        StringBuilder log = new StringBuilder();
        log.append("2026-12-28 10:00:01 INFO start\n");           // L1
        log.append("2026-12-28 10:00:02 INFO loading cert\n");    // L2
        log.append("DEBUG cert dump:\n");                         // L3
        log.append("-----BEGIN PRIVATE KEY-----\n");              // L4
        log.append("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n"); // L5
        log.append("LINE2_SECRET_PAYLOAD_SHOULD_NOT_LEAK\n");     // L6
        log.append("LINE3_SECRET_PAYLOAD_SHOULD_NOT_LEAK\n");     // L7
        log.append("-----END PRIVATE KEY-----\n");                // L8
        for (int line = 9; line <= 24; line++) {
            log.append("2026-12-28 10:00:03 INFO filler line ").append(line).append(" ").append("x".repeat(40)).append("\n");
        }
        log.append("java.lang.RuntimeException: outer\n");        // L25
        log.append("\tat com.erp.order.OrderService.submit(OrderService.java:88)\n"); // L26
        log.append("Caused by: java.sql.SQLException: value too long\n");             // L27
        log.append("\tat com.erp.order.OrderRepo.save(OrderRepo.java:42)\n");         // L28

        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_logs","arguments":{}}}
                """.trim());
        String upBig = mapper.writeValueAsString(mapper.createObjectNode()
                .put("jsonrpc", "2.0").put("id", 4)
                .set("result", mapper.createObjectNode()
                        .set("content", mapper.createArrayNode()
                                .add(mapper.createObjectNode().put("type", "text").put("text", log.toString())))));
        JsonNode bigOut = mapper.readTree(handler.onUpstreamMessage(upBig).respondToClient());
        String summary = bigOut.path("result").path("content").get(0).path("text").asText();

        assertTrue(summary.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        assertTrue(summary.contains("L25: java.lang.RuntimeException: outer"));
        assertTrue(summary.contains("L27: Caused by: java.sql.SQLException: value too long"));
        assertFalse(summary.contains("LINE2_SECRET_PAYLOAD_SHOULD_NOT_LEAK"));

        // Extract handle_id and verify read_chunk on L4..L8 and L25..L28
        String handleId = summary.lines().filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow()
                .substring("handle_id: ".length()).trim();

        JsonNode chunkPem = mapper.readTree(handler.onClientMessage("""
                {"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"shield_read_chunk","arguments":{"handle_id":"%s","start_line":4,"limit":5}}}
                """.formatted(handleId)).respondToClient());
        String pemChunkText = chunkPem.path("result").path("content").get(0).path("text").asText();
        assertTrue(pemChunkText.contains("L4: [REDACTED:PRIVATE_KEY:LINE_1]"));
        assertTrue(pemChunkText.contains("L8: [REDACTED:PRIVATE_KEY:LINE_5]"));
        assertFalse(pemChunkText.contains("MIIEvQIBADAN"));

        JsonNode chunkRoot = mapper.readTree(handler.onClientMessage("""
                {"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"shield_read_chunk","arguments":{"handle_id":"%s","start_line":25,"limit":4}}}
                """.formatted(handleId)).respondToClient());
        String rootChunkText = chunkRoot.path("result").path("content").get(0).path("text").asText();
        assertTrue(rootChunkText.contains("L25: java.lang.RuntimeException: outer"));
        assertTrue(rootChunkText.contains("L27: Caused by: java.sql.SQLException: value too long"));

        // Verify stats.jsonl has ZERO secrets or body content
        String statsContent = Files.readString(statsFile);
        assertFalse(statsContent.contains("secret_token"));
        assertFalse(statsContent.contains("TopSecretPass"));
        assertFalse(statsContent.contains("MIIEvQIBADAN"));
        assertFalse(statsContent.contains("OrderService.submit"));
    }

    @Test
    void handleSecurityCrossSessionExpiredAndEvictedRegression() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-28T00:00:00Z"));
        Clock fakeClock = new Clock() {
            @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(java.time.ZoneId zone) { return this; }
            @Override public Instant instant() { return now.get(); }
        };

        // Small maxBytes = 2048 to trigger LRU eviction
        EvidenceStore store = new EvidenceStore(30L, 2048L, fakeClock);
        String h1 = store.storeRedacted("sessA", "up1", "logs", "A".repeat(1200));

        // 1. Cross-session denied
        assertEquals(EvidenceStore.Status.ACCESS_DENIED,
                store.readChunk("sessB", "up1", h1, 1, 10).status());
        // 2. Cross-upstream denied
        assertEquals(EvidenceStore.Status.ACCESS_DENIED,
                store.readChunk("sessA", "up2", h1, 1, 10).status());

        // 3. Eviction when adding second 1200-byte entry (> 2048 cap)
        String h2 = store.storeRedacted("sessA", "up1", "logs", "B".repeat(1200));
        assertEquals(EvidenceStore.Status.HANDLE_EVICTED,
                store.readChunk("sessA", "up1", h1, 1, 10).status());
        assertEquals(EvidenceStore.Status.OK,
                store.readChunk("sessA", "up1", h2, 1, 10).status());

        // 4. TTL expiration
        now.set(now.get().plusSeconds(31));
        assertEquals(EvidenceStore.Status.HANDLE_EXPIRED,
                store.readChunk("sessA", "up1", h2, 1, 10).status());
    }

    @Test
    void executionPolicySeparateFromCompressionPolicy() throws Exception {
        McpProtocolHandler handler = new McpProtocolHandler(
                strictConfig(null, Set.of("get_logs"), false),
                new RedactionEngine(), new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(null), "s1", "u1"
        );
        // Execution denied tool must be rejected immediately and NOT forwarded to upstream
        McpProtocolHandler.Action denied = handler.onClientMessage("""
                {"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"dangerous_write","arguments":{"sql":"DROP TABLE t"}}}
                """.trim());
        assertNull(denied.forwardToUpstream());
        JsonNode err = mapper.readTree(denied.respondToClient());
        assertEquals(-32001, err.path("error").path("code").asInt());
    }
}
