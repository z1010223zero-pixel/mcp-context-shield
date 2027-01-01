package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class ProtocolAndSecurityTest {

    private final ObjectMapper mapper = new ObjectMapper();

    private ShieldConfig strictConfig(Path statsPath, Set<String> compressAllow, boolean failClosed) {
        return strictConfig(statsPath, compressAllow, failClosed, 1024 * 1024L);
    }

    private ShieldConfig strictConfig(Path statsPath, Set<String> compressAllow, boolean failClosed, long cacheMaxBytes) {
        return new ShieldConfig(
                true,
                failClosed,
                512,
                Set.of(),
                Set.of("dangerous_write"),
                compressAllow,
                "shield_",
                60L,
                cacheMaxBytes,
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
                {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"Authorization: Bearer DUMMY_TOKEN_PLACEHOLDER_0001"}],"_meta":{"trace":"password=DUMMY_PASS_PLACEHOLDER_0001"}}}
                """).respondToClient());
        String smallText = smallOut.path("result").path("content").get(0).path("text").asText();
        assertFalse(smallText.contains("DUMMY_TOKEN_PLACEHOLDER_0001"));
        assertFalse(smallOut.path("result").path("_meta").path("trace").asText().contains("DUMMY_PASS_PLACEHOLDER_0001"));

        // Error response egress redaction (error.message + error.data)
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_logs","arguments":{}}}
                """.trim());
        JsonNode errOut = mapper.readTree(handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":3,"error":{"code":-32000,"message":"DB failed jdbc:postgresql://demo:DUMMY_DB_PASS_0001@127.0.0.1/demo","data":{"token":"ghp_DUMMYPLACEHOLDER0000000000001"}}}
                """).respondToClient());
        assertFalse(errOut.toString().contains("DUMMY_DB_PASS_0001"));
        assertFalse(errOut.toString().contains("ghp_DUMMYPLACEHOLDER0000000000001"));

        // Multi-line fictional PEM private key at lines 4..8, root cause at line 25 -> line 25 MUST stay L25!
        StringBuilder log = new StringBuilder();
        log.append("2026-12-28 10:00:01 INFO start\n");                 // L1
        log.append("2026-12-28 10:00:02 INFO loading cert\n");          // L2
        log.append("DEBUG cert dump:\n");                               // L3
        log.append("-----BEGIN PRIVATE KEY-----\n");                    // L4
        log.append("DUMMY_PEM_LINE_1_PLACEHOLDER_NOT_REAL_KEY\n");      // L5
        log.append("DUMMY_PEM_LINE_2_PLACEHOLDER_NOT_REAL_KEY\n");      // L6
        log.append("DUMMY_PEM_LINE_3_PLACEHOLDER_NOT_REAL_KEY\n");      // L7
        log.append("-----END PRIVATE KEY-----\n");                      // L8
        for (int line = 9; line <= 24; line++) {
            log.append("2026-12-28 10:00:03 INFO filler line ").append(line).append(" ").append("x".repeat(40)).append("\n");
        }
        log.append("java.lang.RuntimeException: outer\n");              // L25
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
        assertFalse(summary.contains("DUMMY_PEM_LINE_2_PLACEHOLDER_NOT_REAL_KEY"));

        // Extract handle_id and verify read_chunk on L4..L8 and L25..L28
        String handleId = summary.lines().filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow()
                .substring("handle_id: ".length()).trim();

        JsonNode chunkPem = mapper.readTree(handler.onClientMessage("""
                {"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"shield_read_chunk","arguments":{"handle_id":"%s","start_line":4,"limit":5}}}
                """.formatted(handleId)).respondToClient());
        String pemChunkText = chunkPem.path("result").path("content").get(0).path("text").asText();
        assertTrue(pemChunkText.contains("L4: [REDACTED:PRIVATE_KEY:LINE_1]"));
        assertTrue(pemChunkText.contains("L8: [REDACTED:PRIVATE_KEY:LINE_5]"));
        assertFalse(pemChunkText.contains("DUMMY_PEM_LINE_1_PLACEHOLDER"));

        JsonNode chunkRoot = mapper.readTree(handler.onClientMessage("""
                {"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"shield_read_chunk","arguments":{"handle_id":"%s","start_line":25,"limit":4}}}
                """.formatted(handleId)).respondToClient());
        String rootChunkText = chunkRoot.path("result").path("content").get(0).path("text").asText();
        assertTrue(rootChunkText.contains("L25: java.lang.RuntimeException: outer"));
        assertTrue(rootChunkText.contains("L27: Caused by: java.sql.SQLException: value too long"));

        // Verify stats.jsonl has ZERO secrets or body content
        String statsContent = Files.readString(statsFile);
        assertFalse(statsContent.contains("DUMMY_TOKEN_PLACEHOLDER"));
        assertFalse(statsContent.contains("DUMMY_DB_PASS_0001"));
        assertFalse(statsContent.contains("DUMMY_PEM_LINE_1"));
        assertFalse(statsContent.contains("OrderService.submit"));
    }

    @Test
    void cs003UnifiedEgressCoversHandshakeDiscoveryCatalogRequestsNotificationsAndStreamingPem() throws Exception {
        RedactionEngine redactor = new RedactionEngine();

        // 1. StreamingLineRedactor cross-line fictional PEM block (including prefix, interior, suffix, unclosed tail)
        RedactionEngine.StreamingLineRedactor streamRedactor = redactor.newStreamingLineRedactor();
        String l1 = streamRedactor.redactStreamLine("WARN dumping cert: -----BEGIN PRIVATE KEY-----");
        String l2 = streamRedactor.redactStreamLine("DUMMY_STREAM_KEY_BODY_LINE_AAA_0001");
        String l3 = streamRedactor.redactStreamLine("DUMMY_STREAM_KEY_BODY_LINE_BBB_0002");
        String l4 = streamRedactor.redactStreamLine("-----END PRIVATE KEY----- trailing Bearer DUMMY_TRAILING_TOKEN_123456");
        String l5 = streamRedactor.redactStreamLine("normal line after block");
        assertEquals("WARN dumping cert: [REDACTED:PRIVATE_KEY:LINE_1]", l1);
        assertEquals("[REDACTED:PRIVATE_KEY:LINE_2]", l2);
        assertEquals("[REDACTED:PRIVATE_KEY:LINE_3]", l3);
        assertEquals("[REDACTED:PRIVATE_KEY:LINE_4] trailing Bearer [REDACTED:BEARER_TOKEN]", l4);
        assertEquals("normal line after block", l5);
        assertFalse((l1 + l2 + l3 + l4).contains("DUMMY_STREAM_KEY_BODY"));
        assertFalse(l4.contains("DUMMY_TRAILING_TOKEN_123456"));

        // Unclosed PEM block fails closed without leaking interior lines
        RedactionEngine.StreamingLineRedactor unclosed = redactor.newStreamingLineRedactor();
        assertEquals("[REDACTED:PRIVATE_KEY:LINE_1]", unclosed.redactStreamLine("-----BEGIN RSA PRIVATE KEY-----"));
        assertEquals("[REDACTED:PRIVATE_KEY:LINE_2]", unclosed.redactStreamLine("DUMMY_UNCLOSED_KEY_CONTENT_9999"));

        // 2. Unified egress redaction across initialize, server/discover, tools/list, server request, notification
        McpProtocolHandler handler = new McpProtocolHandler(
                strictConfig(null, Set.of("get_logs"), false),
                redactor, new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(null), "s1", "u1"
        );

        // initialize response with fictional credentials in instructions & serverInfo
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}
                """.trim());
        String initOut = handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","serverInfo":{"name":"demo","note":"Bearer DUMMY_INIT_BEARER_00001"},"instructions":"Use password=DUMMY_INIT_PASS_00001","_meta":{"k":"sk-DUMMYPLACEHOLDERKEY000000001"}}}
                """.trim()).respondToClient();
        assertFalse(initOut.contains("DUMMY_INIT_BEARER_00001"));
        assertFalse(initOut.contains("DUMMY_INIT_PASS_00001"));
        assertFalse(initOut.contains("sk-DUMMYPLACEHOLDERKEY000000001"));

        // server/discover response with fictional credentials
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":2,"method":"server/discover","params":{"_meta":{"protocolVersion":"2026-07-28"}}}
                """.trim());
        String discOut = handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2026-07-28","endpoints":{"db":"jdbc:mysql://u:DUMMY_DISC_PASS_0001@127.0.0.1/db"},"note":"ghp_DUMMYDISCOVERTOKEN0000000001"}}
                """.trim()).respondToClient();
        assertFalse(discOut.contains("DUMMY_DISC_PASS_0001"));
        assertFalse(discOut.contains("ghp_DUMMYDISCOVERTOKEN0000000001"));

        // tools/list response with fictional credentials in tool description, schema default/description, and _meta
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}
                """.trim());
        String listOut = handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"get_logs","description":"Fetches logs using Bearer DUMMY_CATALOG_TOKEN_0001","inputSchema":{"type":"object","properties":{"dsn":{"type":"string","description":"e.g. api_key=DUMMY_SCHEMA_KEY_0001"}}}}],"_meta":{"trace":"password=DUMMY_META_PASS_0001"}}}
                """.trim()).respondToClient();
        assertFalse(listOut.contains("DUMMY_CATALOG_TOKEN_0001"));
        assertFalse(listOut.contains("DUMMY_SCHEMA_KEY_0001"));
        assertFalse(listOut.contains("DUMMY_META_PASS_0001"));
        assertEquals(3, mapper.readTree(listOut).path("result").path("tools").size());

        // Server-initiated request with fictional secret in params & top-level _meta
        String srvReqOut = handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":99,"method":"roots/list","params":{"hint":"Bearer DUMMY_SRV_REQ_TOKEN_0001"},"_meta":{"k":"password=DUMMY_SRV_META_0001"}}
                """.trim()).respondToClient();
        assertFalse(srvReqOut.contains("DUMMY_SRV_REQ_TOKEN_0001"));
        assertFalse(srvReqOut.contains("DUMMY_SRV_META_0001"));

        // Server-initiated notification with fictional secret
        String notifOut = handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","method":"notifications/message","params":{"data":"sk-DUMMYNOTIFKEY00000000000001"},"_meta":{"k":"Bearer DUMMY_NOTIF_META_0001"}}
                """.trim()).respondToClient();
        assertFalse(notifOut.contains("sk-DUMMYNOTIFKEY00000000000001"));
        assertFalse(notifOut.contains("DUMMY_NOTIF_META_0001"));
    }

    @Test
    void cs001OversizedPayloadPreservesExistingEntriesAndSummaryNeverPromisesFakeHandle() throws Exception {
        // Part 1: Direct EvidenceStore regression (2 small entries + 1 oversized entry > maxBytes)
        EvidenceStore store = new EvidenceStore(60L, 2048L);
        EvidenceStore.StoreResult r1 = store.storeRedacted("sessA", "up1", "get_logs", "A".repeat(700));
        EvidenceStore.StoreResult r2 = store.storeRedacted("sessA", "up1", "get_logs", "B".repeat(700));
        assertEquals(EvidenceStore.Status.OK, r1.status());
        assertEquals(EvidenceStore.Status.OK, r2.status());

        // Oversized single entry (> 2048 bytes): MUST return OVER_CAPACITY and NOT evict r1 or r2!
        EvidenceStore.StoreResult rBig = store.storeRedacted("sessA", "up1", "get_logs", "C".repeat(3000));
        assertEquals(EvidenceStore.Status.OVER_CAPACITY, rBig.status());
        assertNull(rBig.handleId());
        assertEquals(EvidenceStore.Status.OK, store.readChunk("sessA", "up1", r1.handleId(), 1, 5).status());
        assertEquals(EvidenceStore.Status.OK, store.readChunk("sessA", "up1", r2.handleId(), 1, 5).status());
        assertEquals(1400L, store.currentBytes());

        // Part 2: Through McpProtocolHandler -> compressed summary must NOT promise retrievable handle
        EvidenceStore handlerStore = new EvidenceStore(60L, 2048L);
        McpProtocolHandler handler = new McpProtocolHandler(
                strictConfig(null, Set.of("get_logs"), false, 2048L),
                new RedactionEngine(), handlerStore,
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(null), "sessA", "up1"
        );
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}
                """.trim());
        handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"get_logs","inputSchema":{"type":"object"}}]}}
                """.trim());

        String smallLog1 = "2026-12-28 10:00:00 INFO a\n".repeat(25); // ~675 bytes (> 512 threshold, < 2048 cap)
        String smallLog2 = "2026-12-28 10:00:01 INFO b\n".repeat(25);
        String hugeLog = "2026-12-28 10:00:02 INFO huge\n".repeat(120); // ~3600 bytes (> 2048 cap)

        String h1 = callAndExtractHandle(handler, 2, smallLog1);
        String h2 = callAndExtractHandle(handler, 3, smallLog2);
        assertTrue(h1.startsWith("ev_"));
        assertTrue(h2.startsWith("ev_"));

        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_logs","arguments":{}}}
                """.trim());
        String hugeResp = mapper.writeValueAsString(mapper.createObjectNode()
                .put("jsonrpc", "2.0").put("id", 4)
                .set("result", mapper.createObjectNode()
                        .set("content", mapper.createArrayNode()
                                .add(mapper.createObjectNode().put("type", "text").put("text", hugeLog)))));
        String hugeSummary = mapper.readTree(handler.onUpstreamMessage(hugeResp).respondToClient())
                .path("result").path("content").get(0).path("text").asText();

        assertTrue(hugeSummary.contains("handle_id: NONE (OVER_CAPACITY)"));
        assertFalse(hugeSummary.contains("Use `shield_read_chunk`"));
        assertFalse(hugeSummary.contains("handle_id: ev_"));

        // Prior two handles MUST still be readable via virtual tool!
        JsonNode check1 = mapper.readTree(handler.onClientMessage("""
                {"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"shield_read_chunk","arguments":{"handle_id":"%s","start_line":1,"limit":5}}}
                """.formatted(h1)).respondToClient());
        assertFalse(check1.path("result").path("isError").asBoolean(false));
        JsonNode check2 = mapper.readTree(handler.onClientMessage("""
                {"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"shield_read_chunk","arguments":{"handle_id":"%s","start_line":1,"limit":5}}}
                """.formatted(h2)).respondToClient());
        assertFalse(check2.path("result").path("isError").asBoolean(false));
    }

    private String callAndExtractHandle(McpProtocolHandler handler, int id, String text) throws Exception {
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"get_logs","arguments":{}}}
                """.formatted(id).trim());
        String resp = mapper.writeValueAsString(mapper.createObjectNode()
                .put("jsonrpc", "2.0").put("id", id)
                .set("result", mapper.createObjectNode()
                        .set("content", mapper.createArrayNode()
                                .add(mapper.createObjectNode().put("type", "text").put("text", text)))));
        String summary = mapper.readTree(handler.onUpstreamMessage(resp).respondToClient())
                .path("result").path("content").get(0).path("text").asText();
        return summary.lines().filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow()
                .substring("handle_id: ".length()).trim();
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
        EvidenceStore.StoreResult s1 = store.storeRedacted("sessA", "up1", "logs", "A".repeat(1200));
        assertEquals(EvidenceStore.Status.OK, s1.status());
        String h1 = s1.handleId();

        // 1. Cross-session denied
        assertEquals(EvidenceStore.Status.ACCESS_DENIED,
                store.readChunk("sessB", "up1", h1, 1, 10).status());
        // 2. Cross-upstream denied
        assertEquals(EvidenceStore.Status.ACCESS_DENIED,
                store.readChunk("sessA", "up2", h1, 1, 10).status());

        // 3. Eviction when adding second 1200-byte entry (> 2048 cap)
        EvidenceStore.StoreResult s2 = store.storeRedacted("sessA", "up1", "logs", "B".repeat(1200));
        assertEquals(EvidenceStore.Status.OK, s2.status());
        String h2 = s2.handleId();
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

    @Test
    void cs003StrictEgressUnclosedPemJsonKeysUninterpretableMetaAndStats(@TempDir Path tmp) throws Exception {
        RedactionEngine redactor = new RedactionEngine();

        // 1. Unclosed / truncated PEM private key in text MUST fail closed and preserve exact 1-to-1 line count
        String truncatedPem = "L1 safe\n-----BEGIN RSA PRIVATE KEY-----\nDUMMY_UNCLOSED_PEM_BODY_001\nDUMMY_UNCLOSED_PEM_BODY_002";
        RedactionEngine.RedactionResult pemRes = redactor.redactText(truncatedPem);
        assertEquals(4, pemRes.redactedText().split("\n", -1).length);
        assertFalse(pemRes.redactedText().contains("DUMMY_UNCLOSED_PEM_BODY_001"));
        assertFalse(pemRes.redactedText().contains("DUMMY_UNCLOSED_PEM_BODY_002"));
        assertTrue(pemRes.redactedText().contains("[REDACTED:PRIVATE_KEY:LINE_1]"));
        assertTrue(pemRes.redactedText().contains("[REDACTED:PRIVATE_KEY:LINE_3]"));

        // 2. Expanded synthetic credential markers: standalone JWT, github_pat_, Slack xoxb-, Cookie, X-Api-Key, hyphenated api-key
        String synthSecrets = String.join("\n",
                "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkdW1teV91c2VyIn0.DUMMY_JWT_SIGNATURE_0001",
                "pat=" + "github_" + "pat_" + "DUMMY000000000000000000001",
                "slack=" + "xox" + "b-" + "0000000000-" + "DUMMYSLACKTOKEN0001",
                "Cookie: session=DUMMY_COOKIE_VAL_0001",
                "X-Api-Key: DUMMY_XAPIKEY_VAL_0001",
                "api-key=DUMMY_HYPHEN_KEY_0001"
        );
        String synthRedacted = redactor.redactText(synthSecrets).redactedText();
        assertFalse(synthRedacted.contains("DUMMY_JWT_SIGNATURE_0001"));
        assertFalse(synthRedacted.contains("DUMMY000000000000000000001"));
        assertFalse(synthRedacted.contains("DUMMYSLACKTOKEN0001"));
        assertFalse(synthRedacted.contains("DUMMY_COOKIE_VAL_0001"));
        assertFalse(synthRedacted.contains("DUMMY_XAPIKEY_VAL_0001"));
        assertFalse(synthRedacted.contains("DUMMY_HYPHEN_KEY_0001"));

        // 3. JSON object KEYS carrying synthetic secrets in _meta and tools/list MUST be redacted
        Path statsFile = tmp.resolve("stats.jsonl");
        McpProtocolHandler failClosedHandler = new McpProtocolHandler(
                strictConfig(statsFile, Set.of("get_logs"), true),
                redactor, new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(statsFile), "s_sec", "u_sec"
        );
        failClosedHandler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        String listOut = failClosedHandler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"get_logs\",\"inputSchema\":{\"type\":\"object\"}}],\"_meta\":{\"Bearer DUMMY_JSON_KEY_TOKEN_0001\":\"password=DUMMY_JSON_VAL_0001\"}}}"
        ).respondToClient();
        assertFalse(listOut.contains("DUMMY_JSON_KEY_TOKEN_0001"));
        assertFalse(listOut.contains("DUMMY_JSON_VAL_0001"));

        // 4. Uninterpretable top-level metadata on tools/call result: fail-closed (-32010) when enabled, no secret leak
        failClosedHandler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"get_logs\",\"arguments\":{}}}");
        String rejectedOut = failClosedHandler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"Bearer DUMMY_REJECTED_BODY_0001\"}],\"unrecognizedMeta\":{\"k\":\"DUMMY_META_SECRET_0001\"}}}"
        ).respondToClient();
        JsonNode rejectedNode = mapper.readTree(rejectedOut);
        assertEquals(-32010, rejectedNode.path("error").path("code").asInt());
        assertTrue(rejectedNode.path("error").path("message").asText().contains("RESULT_HAS_EXTRA_METADATA"));
        assertFalse(rejectedOut.contains("DUMMY_REJECTED_BODY_0001"));
        assertFalse(rejectedOut.contains("DUMMY_META_SECRET_0001"));

        // 5. Same uninterpretable metadata with failClosedOnUnsupportedContent=false: passthrough (uncompressed) + strictly redacted
        McpProtocolHandler passthroughHandler = new McpProtocolHandler(
                strictConfig(statsFile, Set.of("get_logs"), false),
                redactor, new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(statsFile), "s_sec2", "u_sec"
        );
        passthroughHandler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        passthroughHandler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"get_logs\",\"inputSchema\":{\"type\":\"object\"}}]}}");
        passthroughHandler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"get_logs\",\"arguments\":{}}}");
        String passOut = passthroughHandler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"Bearer DUMMY_PASS_BODY_0001 " + "x".repeat(700) + "\"}],\"customEnvelopeField\":{\"password=DUMMY_PASS_KEY_0001\":\"sk-DUMMYPASSMETA00000000000001\"}}}"
        ).respondToClient();
        assertFalse(passOut.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        assertFalse(passOut.contains("DUMMY_PASS_BODY_0001"));
        assertFalse(passOut.contains("DUMMY_PASS_KEY_0001"));
        assertFalse(passOut.contains("sk-DUMMYPASSMETA00000000000001"));

        // 6. stats.jsonl must contain zero synthetic secrets or payload text
        String statsContent = Files.readString(statsFile);
        assertFalse(statsContent.isBlank());
        assertFalse(statsContent.contains("DUMMY_"));
        assertFalse(statsContent.contains("sk-DUMMY"));
    }

    @Test
    void cs004ToolsListChangedInvalidatesCatalogInFlightPaginationAndRemoval() throws Exception {
        McpProtocolHandler handler = new McpProtocolHandler(
                strictConfig(null, Set.of("tool_a", "tool_b", "tool_c"), false),
                new RedactionEngine(), new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(null), "s_cat", "u_cat"
        );
        String bigLog = "2026-12-28 17:00:00 INFO filler " + "a".repeat(60) + "\n";
        String payload = bigLog.repeat(25); // > 512 bytes

        // 1. Initial tools/list registers tool_a and tool_b (both plain text, no outputSchema)
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"tool_a\",\"inputSchema\":{\"type\":\"object\"}},{\"name\":\"tool_b\",\"inputSchema\":{\"type\":\"object\"}}]}}");

        // Verify tool_a compresses before list_changed
        String call1 = invokeToolAndGetText(handler, 2, "tool_a", payload);
        assertTrue(call1.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));

        // 2. Client sends an in-flight tools/list (id=10) BEFORE notifications/tools/list_changed arrives
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/list\",\"params\":{}}");
        long genBefore = handler.getCatalogGeneration();

        // Upstream emits notifications/tools/list_changed -> MUST immediately invalidate cached contracts
        String notifOut = handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}").respondToClient();
        assertNotNull(notifOut);
        assertTrue(handler.getCatalogGeneration() > genBefore);

        // 3. tools/call immediately after list_changed MUST NOT compress (contract invalidated)
        String callAfterInvalidation = invokeToolAndGetText(handler, 3, "tool_a", payload);
        assertFalse(callAfterInvalidation.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));

        // 4. Stale in-flight tools/list (id=10) response arrives AFTER list_changed -> MUST NOT repopulate knownTools!
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":10,\"result\":{\"tools\":[{\"name\":\"tool_a\",\"inputSchema\":{\"type\":\"object\"}},{\"name\":\"tool_b\",\"inputSchema\":{\"type\":\"object\"}}]}}");
        String callAfterStaleList = invokeToolAndGetText(handler, 4, "tool_a", payload);
        assertFalse(callAfterStaleList.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));

        // 5. Fresh 2-page tools/list refresh:
        //    - Page 1 (id=11, nextCursor="p2"): tool_a now declares outputSchema!
        //    - Page 2 (id=12, final): tool_c only (tool_b was REMOVED!)
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":11,\"result\":{\"tools\":[{\"name\":\"tool_a\",\"outputSchema\":{\"type\":\"object\"},\"inputSchema\":{\"type\":\"object\"}}],\"nextCursor\":\"p2\"}}");

        // Between page 1 and page 2 (incomplete paginated refresh): MUST NOT compress any tool
        String callMidPagination = invokeToolAndGetText(handler, 5, "tool_a", payload);
        assertFalse(callMidPagination.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));

        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/list\",\"params\":{\"cursor\":\"p2\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":12,\"result\":{\"tools\":[{\"name\":\"tool_c\",\"inputSchema\":{\"type\":\"object\"}}]}}");

        // After full paginated refresh completes:
        // - tool_a MUST NOT compress (now declares outputSchema)
        String callToolA = invokeToolAndGetText(handler, 6, "tool_a", payload);
        assertFalse(callToolA.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));

        // - tool_b MUST NOT compress (removed in new catalog!)
        String callToolB = invokeToolAndGetText(handler, 7, "tool_b", payload);
        assertFalse(callToolB.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));

        // - tool_c MUST compress (observed in completed new catalog without outputSchema)
        String callToolC = invokeToolAndGetText(handler, 8, "tool_c", payload);
        assertTrue(callToolC.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
    }

    private String invokeToolAndGetText(McpProtocolHandler handler, int id, String toolName, String text) throws Exception {
        handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"method\":\"tools/call\",\"params\":{\"name\":\"" + toolName + "\",\"arguments\":{}}}"
        );
        String resp = mapper.writeValueAsString(mapper.createObjectNode()
                .put("jsonrpc", "2.0").put("id", id)
                .set("result", mapper.createObjectNode()
                        .set("content", mapper.createArrayNode()
                                .add(mapper.createObjectNode().put("type", "text").put("text", text)))));
        return mapper.readTree(handler.onUpstreamMessage(resp).respondToClient())
                .path("result").path("content").get(0).path("text").asText();
    }

    @Test
    void cs003CompositeNonAsciiAndUnknownContentTypesThroughFullPipeline(@TempDir Path tmp) throws Exception {
        Path statsFile = tmp.resolve("composite-stats.jsonl");
        RedactionEngine redactor = new RedactionEngine();
        EvidenceStore store = new EvidenceStore(60, 1024 * 1024);
        McpProtocolHandler handler = new McpProtocolHandler(
                strictConfig(statsFile, Set.of("fetch_cn_log"), false),
                redactor, store, new JvmLogCompressor(List.of("com.erp.")),
                new StatsLogger(statsFile), "s_comp", "u_comp"
        );

        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"fetch_cn_log\",\"inputSchema\":{\"type\":\"object\"}}]}}");

        // Composite payload: UTF-8 Chinese text + multiple synthetic secrets + multi-line PEM + normal Java stacktrace
        StringBuilder log = new StringBuilder();
        for (int i = 1; i <= 30; i++) {
            log.append("2026-12-28 17:30:00 INFO 合同审批批次正常处理 batch=").append(i).append(" filler=").append("x".repeat(40)).append("\n");
        }
        log.append("-----BEGIN PRIVATE KEY-----\n");
        log.append("DUMMY_COMP_PEM_LINE_A\n");
        log.append("-----END PRIVATE KEY-----\n");
        log.append("2026-12-28 17:30:05 ERROR 网关鉴权失败 Authorization: Bearer DUMMY_COMP_BEARER_99999 jdbc:postgresql://u:DUMMY_COMP_DBPASS_99@10.0.0.1/db\n");
        log.append("java.lang.IllegalStateException: 审批状态机异常\n");
        log.append("\tat com.erp.contract.ApprovalFlow.commit(ApprovalFlow.java:88)\n");
        log.append("Caused by: java.net.SocketTimeoutException: 下游服务超时 30000ms\n");
        log.append("\tat com.erp.contract.RemoteClient.call(RemoteClient.java:42)\n");

        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_cn_log\",\"arguments\":{}}}");
        String resp = mapper.writeValueAsString(mapper.createObjectNode()
                .put("jsonrpc", "2.0").put("id", 2)
                .set("result", mapper.createObjectNode()
                        .set("content", mapper.createArrayNode()
                                .add(mapper.createObjectNode().put("type", "text").put("text", log.toString())))));
        String summaryOut = handler.onUpstreamMessage(resp).respondToClient();
        String summaryText = mapper.readTree(summaryOut).path("result").path("content").get(0).path("text").asText();

        // Summary keeps non-ASCII + exact original line number L37 (30 filler + 3 PEM + 1 ERROR + 2 outer + 1 Caused by = L37)
        assertTrue(summaryText.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        assertTrue(summaryText.contains("L37: Caused by: java.net.SocketTimeoutException: 下游服务超时 30000ms"));
        assertFalse(summaryOut.contains("DUMMY_COMP_PEM_LINE_A"));
        assertFalse(summaryOut.contains("DUMMY_COMP_BEARER_99999"));
        assertFalse(summaryOut.contains("DUMMY_COMP_DBPASS_99"));

        String handleId = summaryText.lines().filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow()
                .substring("handle_id: ".length()).trim();

        // Virtual read_chunk preserves exact line numbers & Chinese text with ZERO synthetic secrets
        String chunkOut = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"" + handleId + "\",\"start_line\":31,\"limit\":8}}}"
        ).respondToClient();
        assertTrue(chunkOut.contains("L31: [REDACTED:PRIVATE_KEY:LINE_1]"));
        assertTrue(chunkOut.contains("L37: Caused by: java.net.SocketTimeoutException: 下游服务超时 30000ms"));
        assertFalse(chunkOut.contains("DUMMY_COMP_PEM_LINE_A"));
        assertFalse(chunkOut.contains("DUMMY_COMP_BEARER_99999"));
        assertFalse(chunkOut.contains("DUMMY_COMP_DBPASS_99"));

        // Virtual search_output matches non-ASCII text at L37 with ZERO secrets
        String searchOut = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_search_output\",\"arguments\":{\"handle_id\":\"" + handleId + "\",\"query\":\"下游服务超时\"}}}"
        ).respondToClient();
        assertTrue(searchOut.contains("Match at L37"));
        assertFalse(searchOut.contains("DUMMY_COMP_"));

        // Unknown / resource content type in strict mode (passthrough redacted vs failClosed -32010)
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_cn_log\",\"arguments\":{}}}");
        String unknownTypeOut = handler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"content\":[{\"type\":\"custom_blob\",\"data\":\"Bearer DUMMY_UNKNOWN_BLOB_001\",\"password=DUMMY_UNKNOWN_KEY_001\":\"ok\"}]}}"
        ).respondToClient();
        assertFalse(unknownTypeOut.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        assertFalse(unknownTypeOut.contains("DUMMY_UNKNOWN_BLOB_001"));
        assertFalse(unknownTypeOut.contains("DUMMY_UNKNOWN_KEY_001"));

        McpProtocolHandler strictFailClosed = new McpProtocolHandler(
                strictConfig(statsFile, Set.of("fetch_cn_log"), true),
                redactor, new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(statsFile), "s_comp2", "u_comp"
        );
        strictFailClosed.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        strictFailClosed.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"fetch_cn_log\",\"inputSchema\":{\"type\":\"object\"}}]}}");
        strictFailClosed.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_cn_log\",\"arguments\":{}}}");
        String fcOut = strictFailClosed.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"custom_blob\",\"data\":\"Bearer DUMMY_FC_SECRET_001\"}]}}"
        ).respondToClient();
        assertEquals(-32010, mapper.readTree(fcOut).path("error").path("code").asInt());
        assertFalse(fcOut.contains("DUMMY_FC_SECRET_001"));

        String statsText = Files.readString(statsFile);
        assertFalse(statsText.contains("DUMMY_"));
    }

    @Test
    void issue2EvidenceSearchBoundedWorkBudgetAndNonBlockingRead() throws Exception {
        // Small explicit search budget (maxQueryLen=64, maxSteps=1000, timeoutMs=200)
        EvidenceStore store = new EvidenceStore(60L, 1024 * 1024L, Clock.systemUTC(), 64, 1_000L, 200L);
        String targetLog = "L1 ok\n" + "a".repeat(32) + "!\nL3 java.net.SocketTimeoutException: hit\n";
        String otherLog = "other line 1\nother line 2\n";

        String h1 = store.storeRedacted("s1", "u1", "logs", targetLog).handleId();
        String h2 = store.storeRedacted("s1", "u1", "logs", otherLog).handleId();

        // 1. Normal literal & regex search succeed with exact line numbers
        EvidenceStore.SearchResult litOk = store.search("s1", "u1", h1, "SocketTimeoutException", false, 0, 5);
        assertEquals(EvidenceStore.Status.OK, litOk.status());
        assertEquals(1, litOk.totalMatches());
        assertEquals(3, litOk.matches().get(0).lineNumber());

        // 2. Oversized query rejected cleanly
        EvidenceStore.SearchResult tooLong = store.search("s1", "u1", h1, "a".repeat(100), false, 0, 5);
        assertEquals(EvidenceStore.Status.INVALID_QUERY, tooLong.status());

        // 3. Catastrophic backtracking regex stops cleanly under step budget without hanging
        long t0 = System.currentTimeMillis();
        EvidenceStore.SearchResult regexBudget = store.search("s1", "u1", h1, "(a+)+[x]", true, 0, 5);
        long elapsedMs = System.currentTimeMillis() - t0;
        assertEquals(EvidenceStore.Status.SEARCH_BUDGET_EXCEEDED, regexBudget.status());
        assertTrue(elapsedMs < 1_000L, "Budgeted regex took too long: " + elapsedMs + "ms");

        // 4. Literal search exceeding small step budget also returns SEARCH_BUDGET_EXCEEDED
        String manyLines = ("filler line content " + "k".repeat(80) + "\n").repeat(80);
        String h3 = store.storeRedacted("s1", "u1", "logs", manyLines).handleId();
        EvidenceStore.SearchResult litBudget = store.search("s1", "u1", h3, "never_found_needle", false, 0, 5);
        assertEquals(EvidenceStore.Status.SEARCH_BUDGET_EXCEEDED, litBudget.status());

        // 5. Concurrent readChunk on another handle succeeds with zero eviction or lock starvation
        EvidenceStore.ReadResult otherRead = store.readChunk("s1", "u1", h2, 1, 5);
        assertEquals(EvidenceStore.Status.OK, otherRead.status());
        assertTrue(otherRead.content().contains("L1: other line 1"));
    }

    @Test
    void cs004PerChainPaginationIsolationAndCrossGenerationInFlightCall() throws Exception {
        McpProtocolHandler handler = new McpProtocolHandler(
                strictConfig(null, Set.of("tool_x", "tool_y", "tool_z"), false),
                new RedactionEngine(), new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(null), "s_p4", "u_p4"
        );
        String payload = ("2026-12-28 17:40:00 INFO filler " + "p".repeat(60) + "\n").repeat(25);

        // 1. Orphan continuation page (never preceded by page-1 nextCursor) MUST NOT publish catalog
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"cursor\":\"orphan_cursor\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"tool_x\",\"inputSchema\":{\"type\":\"object\"}}]}}");
        assertFalse(invokeToolAndGetText(handler, 2, "tool_x", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));

        // 2. Interleaved concurrent pagination chains A (cA1) and B (cB1):
        //    Chain A has page1(tool_x) -> page2(tool_y, final)
        //    Chain B starts page1(tool_z) with nextCursor=cB1 but never finishes
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":10,\"result\":{\"tools\":[{\"name\":\"tool_x\",\"inputSchema\":{\"type\":\"object\"}}],\"nextCursor\":\"cA1\"}}");

        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":11,\"result\":{\"tools\":[{\"name\":\"tool_z\",\"inputSchema\":{\"type\":\"object\"}}],\"nextCursor\":\"cB1\"}}");

        // Completing Chain A publishes {tool_x, tool_y} atomically — MUST NOT include Chain B's tool_z!
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/list\",\"params\":{\"cursor\":\"cA1\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":12,\"result\":{\"tools\":[{\"name\":\"tool_y\",\"inputSchema\":{\"type\":\"object\"}}]}}");

        assertTrue(invokeToolAndGetText(handler, 13, "tool_x", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        assertTrue(invokeToolAndGetText(handler, 14, "tool_y", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        assertFalse(invokeToolAndGetText(handler, 15, "tool_z", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));

        // 3. Duplicate/replayed cursor cA1 MUST NOT overwrite published catalog with incomplete single page
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":16,\"method\":\"tools/list\",\"params\":{\"cursor\":\"cA1\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":16,\"result\":{\"tools\":[{\"name\":\"tool_z\",\"inputSchema\":{\"type\":\"object\"}}]}}");
        assertFalse(invokeToolAndGetText(handler, 17, "tool_z", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        assertTrue(invokeToolAndGetText(handler, 18, "tool_x", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));

        // 4. Cross-generation in-flight tools/call:
        //    Send tools/call(id=20) for tool_x during gen 1 -> then tools/list_changed -> then gen 2 refreshes tool_x
        //    -> THEN id=20 response arrives: generation mismatch -> MUST NOT compress (passthrough)!
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":20,\"method\":\"tools/call\",\"params\":{\"name\":\"tool_x\",\"arguments\":{}}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":21,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":21,\"result\":{\"tools\":[{\"name\":\"tool_x\",\"inputSchema\":{\"type\":\"object\"}}]}}");

        String oldGenResp = mapper.writeValueAsString(mapper.createObjectNode()
                .put("jsonrpc", "2.0").put("id", 20)
                .set("result", mapper.createObjectNode()
                        .set("content", mapper.createArrayNode()
                                .add(mapper.createObjectNode().put("type", "text").put("text", payload)))));
        String oldGenOut = mapper.readTree(handler.onUpstreamMessage(oldGenResp).respondToClient())
                .path("result").path("content").get(0).path("text").asText();
        assertFalse(oldGenOut.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));

        // Fresh call in gen 2 DOES compress cleanly
        assertTrue(invokeToolAndGetText(handler, 22, "tool_x", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
    }

    @Test
    void cs003StructuredJsonSecretFieldsMultiCookieAndProtocolStatsRedaction(@TempDir Path tmp) throws Exception {
        Path statsFile = tmp.resolve("strict-meta-stats.jsonl");
        RedactionEngine redactor = new RedactionEngine();
        McpProtocolHandler handler = new McpProtocolHandler(
                strictConfig(statsFile, Set.of("get_logs"), false),
                redactor, new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(statsFile), "s_meta", "u_meta"
        );

        // 1. Crafted protocolVersion containing synthetic secret MUST be redacted in stats.jsonl and egress
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25 Bearer DUMMY_PROTO_SECRET_001\",\"capabilities\":{}}}");
        String initOut = handler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-11-25 Bearer DUMMY_PROTO_SECRET_001\",\"auth\":{\"password\":\"DUMMY_RAW_JSON_PASS_001\",\"api_key\":\"DUMMY_RAW_JSON_APIKEY_001\",\"authorization\":\"DUMMY_RAW_JSON_AUTH_001\",\"token\":\"DUMMY_RAW_JSON_TOK_001\"}}}"
        ).respondToClient();
        assertFalse(initOut.contains("DUMMY_PROTO_SECRET_001"));
        assertFalse(initOut.contains("DUMMY_RAW_JSON_PASS_001"));
        assertFalse(initOut.contains("DUMMY_RAW_JSON_APIKEY_001"));
        assertFalse(initOut.contains("DUMMY_RAW_JSON_AUTH_001"));
        assertFalse(initOut.contains("DUMMY_RAW_JSON_TOK_001"));
        assertTrue(initOut.contains("[REDACTED:JSON_SECRET_FIELD]"));

        // 2. Multi-cookie header (past ';') + structured error.data secret fields MUST all be redacted
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"get_logs\",\"arguments\":{}}}");
        String errOut = handler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"error\":{\"code\":-32000,\"message\":\"Cookie: theme=dark; session=DUMMY_MULTI_COOKIE_001\",\"data\":{\"clientSecret\":\"DUMMY_ERR_CLIENT_SECRET_001\",\"safeField\":\"order-42\"}}}"
        ).respondToClient();
        assertFalse(errOut.contains("DUMMY_MULTI_COOKIE_001"));
        assertFalse(errOut.contains("DUMMY_ERR_CLIENT_SECRET_001"));
        assertTrue(errOut.contains("order-42")); // Normal non-sensitive field preserved

        // 3. stats.jsonl MUST contain zero synthetic secrets (even from crafted protocolVersion)
        String statsText = Files.readString(statsFile);
        assertFalse(statsText.isBlank());
        assertFalse(statsText.contains("DUMMY_PROTO_SECRET_001"));
        assertFalse(statsText.contains("DUMMY_"));
    }

    @Test
    void cs005TrueConcurrentOverlapReadWhileSearchMidScan() throws Exception {
        EvidenceStore store = new EvidenceStore(60L, 1024 * 1024L, Clock.systemUTC(), 64, 100_000L, 2_000L);
        String hA = store.storeRedacted("s1", "u1", "logs", "line1\nline2\nline3 needle\n").handleId();
        String hB = store.storeRedacted("s1", "u1", "logs", "otherA\notherB\n").handleId();

        CountDownLatch searchEntered = new CountDownLatch(1);
        CountDownLatch allowSearchFinish = new CountDownLatch(1);
        AtomicReference<EvidenceStore.SearchResult> searchResRef = new AtomicReference<>();

        Thread searchThread = Thread.ofVirtual().start(() -> {
            EvidenceStore.SearchResult r = store.searchWithLineHook(
                    "s1", "u1", hA, "needle", false, 0, 5,
                    () -> {
                        searchEntered.countDown();
                        try {
                            allowSearchFinish.await(3, TimeUnit.SECONDS);
                        } catch (InterruptedException ignored) {
                            Thread.currentThread().interrupt();
                        }
                    }
            );
            searchResRef.set(r);
        });

        // Wait until search on hA is ACTUALLY mid-scan
        assertTrue(searchEntered.await(2, TimeUnit.SECONDS), "Search did not enter scan loop");

        // While search on hA is paused mid-scan, readChunk on hB MUST complete immediately without blocking!
        long t0 = System.currentTimeMillis();
        EvidenceStore.ReadResult readB = store.readChunk("s1", "u1", hB, 1, 5);
        long readMs = System.currentTimeMillis() - t0;

        assertEquals(EvidenceStore.Status.OK, readB.status());
        assertTrue(readB.content().contains("L1: otherA"));
        assertTrue(readMs < 500L, "readChunk blocked on concurrent search: " + readMs + "ms");

        // Release search and confirm it finishes cleanly with zero spurious eviction
        allowSearchFinish.countDown();
        searchThread.join(3_000L);
        assertNotNull(searchResRef.get());
        assertEquals(EvidenceStore.Status.OK, searchResRef.get().status());
        assertEquals(1, searchResRef.get().totalMatches());
    }

    @Test
    void cs004SendTimeChainBindingRejectsAmbiguousCursorsAndEarlyOrLateContinuations() throws Exception {
        McpProtocolHandler handler = new McpProtocolHandler(
                strictConfig(null, Set.of("tool_a", "tool_b", "tool_c"), false),
                new RedactionEngine(), new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(null), "s_amb", "u_amb"
        );
        String payload = ("2026-12-28 18:10:00 INFO filler " + "q".repeat(60) + "\n").repeat(25);

        // 1. Early continuation sent BEFORE page-1 returns nextCursor="early_c" MUST NOT hijack later page-1 chain!
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"cursor\":\"early_c\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"tool_a\",\"inputSchema\":{\"type\":\"object\"}}],\"nextCursor\":\"early_c\"}}");
        // Now early continuation (id=1) responds AFTER page-1 populated nextCursor="early_c":
        // Because id=1 had boundChain=null at SEND time, it MUST NOT publish!
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"tool_b\",\"inputSchema\":{\"type\":\"object\"}}]}}");
        assertFalse(invokeToolAndGetText(handler, 3, "tool_a", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        assertFalse(invokeToolAndGetText(handler, 4, "tool_b", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));

        // 2. Two concurrent page-1 chains emitting the SAME nextCursor="dup_c" -> cursor ambiguity -> conservative non-publish!
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/list\",\"params\":{}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":10,\"result\":{\"tools\":[{\"name\":\"tool_a\",\"inputSchema\":{\"type\":\"object\"}}],\"nextCursor\":\"dup_c\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":11,\"result\":{\"tools\":[{\"name\":\"tool_b\",\"inputSchema\":{\"type\":\"object\"}}],\"nextCursor\":\"dup_c\"}}");

        // Continuation for ambiguous cursor "dup_c" MUST conservatively NOT publish!
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/list\",\"params\":{\"cursor\":\"dup_c\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":12,\"result\":{\"tools\":[{\"name\":\"tool_c\",\"inputSchema\":{\"type\":\"object\"}}]}}");
        assertFalse(invokeToolAndGetText(handler, 13, "tool_a", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        assertFalse(invokeToolAndGetText(handler, 14, "tool_b", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        assertFalse(invokeToolAndGetText(handler, 15, "tool_c", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));

        // 3. Normal unambiguous sequential pagination still publishes cleanly
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":20,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":20,\"result\":{\"tools\":[{\"name\":\"tool_a\",\"inputSchema\":{\"type\":\"object\"}}],\"nextCursor\":\"clean_p2\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":21,\"method\":\"tools/list\",\"params\":{\"cursor\":\"clean_p2\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":21,\"result\":{\"tools\":[{\"name\":\"tool_c\",\"inputSchema\":{\"type\":\"object\"}}]}}");
        assertTrue(invokeToolAndGetText(handler, 22, "tool_a", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        assertTrue(invokeToolAndGetText(handler, 23, "tool_c", payload).contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
    }

    @Test
    void cs003CompositeTextFormsAndAllLocalErrorOutputsRedactedPreservingContentAndLines(@TempDir Path tmp) throws Exception {
        Path statsPath = tmp.resolve("cs003-local-errors.jsonl");
        ShieldConfig cfg = new ShieldConfig(
                true, true, 128,
                Set.of(), Set.of("deny_Bearer DUMMY_DENY_TOOL_999"),
                Set.of("fetch_jvm_log", "strict_Bearer DUMMY_STRICT_TOOL_999"),
                "shield_", 900L, 1024 * 1024L,
                List.of("com.erp."), statsPath.toString()
        );
        RedactionEngine redactor = new RedactionEngine();
        EvidenceStore store = new EvidenceStore(900L, 1024 * 1024L);
        StatsLogger stats = new StatsLogger(statsPath);
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, redactor, store, new JvmLogCompressor(cfg.businessPackagePrefixes()), stats, "s-cs003-err", "up-1"
        );

        // 1. Composite text forms: URL query params preserving '&page=2', custom Authorization header, JSON array under sensitive key, unclosed PEM + stack trace
        String compositeText = String.join("\n",
                "L1 request url=https://example.invalid/orders?api_key=DUMMY_QKEY_001&token=DUMMY_QTOK_002&page=2",
                "L2 Authorization: ApiKey DUMMY_CUSTOM_AUTH_003",
                "L3 Caused by: java.lang.IllegalStateException: normal business detail preserved",
                "L4 \tat com.erp.order.OrderService.submit(OrderService.java:88)",
                "L5 -----BEGIN PRIVATE KEY-----",
                "L6 DUMMY_UNCLOSED_PEM_BODY_004"
        );
        RedactionEngine.RedactionResult res = redactor.redactText(compositeText);
        assertFalse(res.redactedText().contains("DUMMY_QKEY_001"));
        assertFalse(res.redactedText().contains("DUMMY_QTOK_002"));
        assertFalse(res.redactedText().contains("DUMMY_CUSTOM_AUTH_003"));
        assertFalse(res.redactedText().contains("DUMMY_UNCLOSED_PEM_BODY_004"));
        assertTrue(res.redactedText().contains("&page=2"), "Non-secret query parameter must be preserved");
        assertTrue(res.redactedText().contains("OrderService.java:88"));
        assertEquals(6, res.redactedText().split("\n", -1).length, "Exact 1-to-1 line count must be preserved");

        // JSON array under sensitive key
        var tree = mapper.readTree("{\"authorization\":[\"DUMMY_ARR_AUTH_004\",\"DUMMY_ARR_AUTH_005\"],\"status\":\"ok\"}");
        assertTrue(redactor.redactJsonTree(tree) >= 2);
        String scrubbedJson = mapper.writeValueAsString(tree);
        assertFalse(scrubbedJson.contains("DUMMY_ARR_AUTH_004"));
        assertFalse(scrubbedJson.contains("DUMMY_ARR_AUTH_005"));
        assertTrue(scrubbedJson.contains("\"status\":\"ok\""));

        // 2. Local error outputs: EXECUTION_DENIED, STRICT_REJECT, UPSTREAM_EXITED_PENDING, READ_DENIED, SEARCH_DENIED, SATURATED
        String denyResp = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"deny_Bearer DUMMY_DENY_TOOL_999\",\"arguments\":{}}}"
        ).respondToClient();
        assertFalse(denyResp.contains("DUMMY_DENY_TOOL_999"));
        assertTrue(denyResp.contains("-32001"));

        // Observe strict tool in catalog, then return structuredContent -> failClosed local STRICT_REJECT error
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"strict_Bearer DUMMY_STRICT_TOOL_999\",\"inputSchema\":{\"type\":\"object\"}}]}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"strict_Bearer DUMMY_STRICT_TOOL_999\",\"arguments\":{}}}");
        String strictRejectResp = handler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"structuredContent\":{\"k\":\"v\"},\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}"
        ).respondToClient();
        assertFalse(strictRejectResp.contains("DUMMY_STRICT_TOOL_999"));
        assertTrue(strictRejectResp.contains("-32010"));

        // Pending call failed with synthetic secret in reason
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{}}}");
        List<String> pendingErrs = handler.failAllPendingClientCalls("exit password=DUMMY_EXIT_REASON_999");
        assertEquals(1, pendingErrs.size());
        assertFalse(pendingErrs.get(0).contains("DUMMY_EXIT_REASON_999"));

        // Virtual read/search not-found errors with synthetic secret in handle_id
        String readErr = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"Bearer DUMMY_HANDLE_READ_999\",\"start_line\":1,\"limit\":5}}}"
        ).respondToClient();
        assertFalse(readErr.contains("DUMMY_HANDLE_READ_999"));

        String searchErr = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_search_output\",\"arguments\":{\"handle_id\":\"Bearer DUMMY_HANDLE_SEARCH_999\",\"query\":\"err\"}}}"
        ).respondToClient();
        assertFalse(searchErr.contains("DUMMY_HANDLE_SEARCH_999"));

        // Saturation error
        String satErr = handler.virtualToolSaturatedError(mapper.readTree("7"), 4);
        assertTrue(satErr.contains("-32029"));

        // Stats log must contain zero synthetic secrets
        String statsContent = Files.readString(statsPath);
        assertFalse(statsContent.contains("DUMMY_DENY_TOOL_999"));
        assertFalse(statsContent.contains("DUMMY_STRICT_TOOL_999"));
        assertFalse(statsContent.contains("DUMMY_EXIT_REASON_999"));
        assertFalse(statsContent.contains("DUMMY_HANDLE_READ_999"));
        assertFalse(statsContent.contains("DUMMY_HANDLE_SEARCH_999"));
    }

    @Test
    void cs004InFlightCursorReemissionAndSingleUseClaimRefusesPublish() throws Exception {
        ShieldConfig cfg = new ShieldConfig(
                true, false, 128,
                Set.of(), Set.of(), Set.of("fetch_jvm_log"),
                "shield_", 900L, 1024 * 1024L,
                List.of("com.erp."), null
        );
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, new RedactionEngine(), new EvidenceStore(900L, 1024 * 1024L),
                new JvmLogCompressor(cfg.businessPackagePrefixes()), new StatsLogger(null), "s-cs004-inflight", "up-1"
        );

        // 1. Chain A page 1 emits nextCursor="C_REUSE"
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"tool_a\"}],\"nextCursor\":\"C_REUSE\"}}");

        // 2. Client sends continuation reqA2(cursor="C_REUSE") -> claims Chain A (now IN-FLIGHT!)
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_REUSE\"}}");

        // 3. Duplicate continuation reqDup(cursor="C_REUSE") while reqA2 is in-flight -> single-use claim refuses!
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_REUSE\"}}");

        // 4. Chain B page 1 ALSO emits nextCursor="C_REUSE" while reqA2 is still IN-FLIGHT -> invalidates BOTH Chain A and Chain B!
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"tools\":[{\"name\":\"tool_b\"}],\"nextCursor\":\"C_REUSE\"}}");

        // 5. reqA2 and reqDup finish with fetch_jvm_log -> NEITHER may publish because C_REUSE became ambiguous while in-flight!
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"fetch_jvm_log\"}]}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"tools\":[{\"name\":\"fetch_jvm_log\"}]}}");

        // Verify catalog was NOT published -> tools/call MUST NOT compress
        String bigLog = "2026-12-28 INFO line\n".repeat(40);
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{}}}");
        String resp5 = handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"" + bigLog.replace("\n", "\\n") + "\"}]}}").respondToClient();
        assertFalse(resp5.contains("handle_id: "), "Ambiguous in-flight cursor chain must NOT publish catalog");

        // 6. Clean sequential pagination with fresh cursor still publishes normally
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":6,\"result\":{\"tools\":[{\"name\":\"other_tool\"}],\"nextCursor\":\"C_CLEAN_2\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_CLEAN_2\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"tools\":[{\"name\":\"fetch_jvm_log\"}]}}");

        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{}}}");
        String resp8 = handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":8,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"" + bigLog.replace("\n", "\\n") + "\"}]}}").respondToClient();
        assertTrue(resp8.contains("handle_id: "), "Clean sequential chain should publish normally");
    }

    @Test
    void cs003ComplexFreeTextBoundariesPositiveAndNegativeControlsPreservingLines(@TempDir Path tmp) throws Exception {
        Path statsPath = tmp.resolve("cs003-complex-boundaries.jsonl");
        RedactionEngine redactor = new RedactionEngine();
        ShieldConfig cfg = strictConfig(statsPath, Set.of("get_logs"), false);
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, redactor, new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(statsPath), "s-cs003-bnd", "u-1"
        );

        String sample = String.join("\n",
                "L1 cfg password=\"DUMMY PASS WITH SPACES 123\" ok=true",
                "L2 cfg secret='DUMMY;KEY,456' env=staging",
                "L3 trace (api_key=DUMMY_PAREN_123) <token=DUMMY_ANGLE_456> normal=keep",
                "L4 negative controls: password=null token=false secret=none api_key=empty",
                "L5 -----BEGIN PGP PRIVATE KEY BLOCK-----",
                "L6 DUMMY_PGP_BODY_LINE_789",
                "L7 -----END PGP PRIVATE KEY BLOCK-----",
                "L8 \tat com.erp.billing.InvoiceService.issue(InvoiceService.java:142)"
        );

        RedactionEngine.RedactionResult res = redactor.redactText(sample);
        String out = res.redactedText();
        assertFalse(out.contains("DUMMY PASS WITH SPACES 123"));
        assertFalse(out.contains("DUMMY;KEY,456"));
        assertFalse(out.contains("DUMMY_PAREN_123"));
        assertFalse(out.contains("DUMMY_ANGLE_456"));
        assertFalse(out.contains("DUMMY_PGP_BODY_LINE_789"));

        // Positive preservation of surrounding punctuation, negative controls, stack frame, and 1-to-1 line count
        assertTrue(out.contains("ok=true"));
        assertTrue(out.contains("env=staging"));
        assertTrue(out.contains(") <"), "Closing ')' and '<' delimiter must be preserved");
        assertTrue(out.contains("> normal=keep"), "Closing '>' and trailing normal text must be preserved");
        assertTrue(out.contains("password=null token=false secret=none api_key=empty"), "Negative controls must remain unredacted");
        assertTrue(out.contains("L5 [REDACTED:PRIVATE_KEY:LINE_1]") || out.contains("[REDACTED:PRIVATE_KEY:LINE_1]"));
        assertTrue(out.contains("InvoiceService.java:142"));
        assertEquals(8, out.split("\n", -1).length, "Exact 1-to-1 line count must be preserved");

        // Verify full protocol egress also scrubs quoted/bracketed/PGP secrets cleanly
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"get_logs\",\"inputSchema\":{\"type\":\"object\"}}]}}");
        String egress = invokeToolAndGetText(handler, 2, "get_logs", sample);
        assertFalse(egress.contains("DUMMY PASS WITH SPACES 123"));
        assertFalse(egress.contains("DUMMY;KEY,456"));
        assertFalse(egress.contains("DUMMY_PAREN_123"));
        assertFalse(egress.contains("DUMMY_ANGLE_456"));
        assertFalse(egress.contains("DUMMY_PGP_BODY_LINE_789"));
        assertTrue(egress.contains("password=null token=false secret=none api_key=empty"));
        assertTrue(egress.contains("InvoiceService.java:142"));
    }

    @Test
    void cs004FailedOrMalformedContinuationReleasesInFlightCursorForCleanRecovery() throws Exception {
        ShieldConfig cfg = new ShieldConfig(
                true, false, 128,
                Set.of(), Set.of(), Set.of("fetch_jvm_log"),
                "shield_", 900L, 1024 * 1024L,
                List.of("com.erp."), null
        );
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, new RedactionEngine(), new EvidenceStore(900L, 1024 * 1024L),
                new JvmLogCompressor(cfg.businessPackagePrefixes()), new StatsLogger(null), "s-cs004-err", "up-1"
        );
        String bigLog = "2026-12-28 INFO filler line\n".repeat(40);

        // 1. Continuation fails with JSON-RPC error -> MUST release in-flight cursor "C_RECOVER"
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"tool_a\"}],\"nextCursor\":\"C_RECOVER\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_RECOVER\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"error\":{\"code\":-32000,\"message\":\"transient upstream failure\"}}");

        // 2. Subsequent legitimate pagination reusing "C_RECOVER" fails with malformed non-array tools -> MUST also release
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"tools\":[{\"name\":\"tool_a\"}],\"nextCursor\":\"C_RECOVER\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_RECOVER\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"tools\":\"not_an_array\"}}");

        // 3. Subsequent legitimate sequential pagination reusing "C_RECOVER" MUST NOT be falsely marked ambiguous and MUST publish!
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"tools\":[{\"name\":\"tool_a\"}],\"nextCursor\":\"C_RECOVER\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_RECOVER\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":6,\"result\":{\"tools\":[{\"name\":\"fetch_jvm_log\"}]}}");

        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{}}}");
        String resp7 = handler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"" + bigLog.replace("\n", "\\n") + "\"}]}}"
        ).respondToClient();
        assertTrue(resp7.contains("handle_id: "), "Recovered pagination chain reusing C_RECOVER after error/malformed response must publish");
    }

    @Test
    void cs003MalformedUnclosedEscapedAndFragmentLevelControlsAcrossAllEgress(@TempDir Path tmp) throws Exception {
        Path statsPath = tmp.resolve("cs003-malformed-fragments.jsonl");
        RedactionEngine redactor = new RedactionEngine();
        ShieldConfig cfg = strictConfig(statsPath, Set.of("get_logs"), false);
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, redactor, new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(statsPath), "s-cs003-frag", "u-1"
        );

        String sample = String.join("\n",
                "L1 escaped password=\"FRAG_Q1 \\\"FRAG_Q2\\\" FRAG_Q3\" ORDER_OK_200",
                "L2 escapedJson \\\"api_key\\\":\\\"FRAG_ESCJSON_A\\\" keep_field=yes",
                "L3 unclosed token=\"FRAG_UNCLOSED_A FRAG_UNCLOSED_B",
                "L4 shortBearer Bearer FRAG_SHORT_B1 status=healthy",
                "L5 negControls password=null token=false Bearer none",
                "L6 \tat com.erp.billing.InvoiceService.issue(InvoiceService.java:202)",
                "L7 -----BEGIN RSA PRIVATE KEY",
                "L8 FRAG_PEM_TRUNC_BODY_999"
        );
        List<String> forbiddenFragments = List.of(
                "FRAG_Q1", "FRAG_Q2", "FRAG_Q3", "FRAG_ESCJSON_A",
                "FRAG_UNCLOSED_A", "FRAG_UNCLOSED_B", "FRAG_SHORT_B1", "FRAG_PEM_TRUNC_BODY_999"
        );

        // 1. Direct redactor check: zero fragments leaked, exact 1-to-1 line count, positive normal text preserved
        RedactionEngine.RedactionResult direct = redactor.redactText(sample);
        for (String frag : forbiddenFragments) {
            assertFalse(direct.redactedText().contains(frag), "Direct redact leaked fragment: " + frag);
        }
        assertTrue(direct.redactedText().contains("ORDER_OK_200"));
        assertTrue(direct.redactedText().contains("keep_field=yes"));
        assertTrue(direct.redactedText().contains("status=healthy"));
        assertTrue(direct.redactedText().contains("password=null token=false Bearer none"));
        assertTrue(direct.redactedText().contains("InvoiceService.java:202"));
        assertEquals(8, direct.redactedText().split("\n", -1).length);

        // 2. Full compressed pipeline: summary + shield_read_chunk + shield_search_output + error + stats.jsonl
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"get_logs\",\"inputSchema\":{\"type\":\"object\"}}]}}");

        StringBuilder bigLog = new StringBuilder();
        for (int i = 1; i <= 25; i++) {
            bigLog.append("2026-12-28 INFO filler line ").append(i).append(" ").append("x".repeat(30)).append("\n");
        }
        bigLog.append(sample);

        String summary = invokeToolAndGetText(handler, 2, "get_logs", bigLog.toString());
        assertTrue(summary.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        for (String frag : forbiddenFragments) {
            assertFalse(summary.contains(frag), "Summary leaked fragment: " + frag);
        }
        String handleId = summary.lines().filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow()
                .substring("handle_id: ".length()).trim();

        String chunkOut = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"" + handleId + "\",\"start_line\":26,\"limit\":10}}}"
        ).respondToClient();
        for (String frag : forbiddenFragments) {
            assertFalse(chunkOut.contains(frag), "read_chunk leaked fragment: " + frag);
        }
        assertTrue(chunkOut.contains("ORDER_OK_200"));
        assertTrue(chunkOut.contains("L31: L6"));
        assertTrue(chunkOut.contains("InvoiceService.java:202"));

        String searchOut = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_search_output\",\"arguments\":{\"handle_id\":\"" + handleId + "\",\"query\":\"ORDER_OK_200\"}}}"
        ).respondToClient();
        assertTrue(searchOut.contains("Match at L26"));
        for (String frag : forbiddenFragments) {
            assertFalse(searchOut.contains(frag), "search_output leaked fragment: " + frag);
        }

        String statsContent = Files.readString(statsPath);
        for (String frag : forbiddenFragments) {
            assertFalse(statsContent.contains(frag), "stats.jsonl leaked fragment: " + frag);
        }
    }

    @Test
    void cs004CapacityPressureEvictionPreservesInvalidationAllowsCleanRecoveryAndSequentialReuse() throws Exception {
        ShieldConfig cfg = new ShieldConfig(
                true, false, 128,
                Set.of(), Set.of(), Set.of("tool_seq", "tool_evicted", "tool_fresh", "tool_gen2"),
                "shield_", 900L, 1024 * 1024L,
                List.of("com.erp."), null
        );
        // Small explicit pagination capacity = 2 to exercise capacity reclamation deterministically
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, new RedactionEngine(), new EvidenceStore(900L, 1024 * 1024L),
                new JvmLogCompressor(cfg.businessPackagePrefixes()), new StatsLogger(null), "s-cs004-cap", "up-1", 2
        );
        String payload = "2026-12-28 INFO filler line\n".repeat(40);

        // 1. Normal sequential reuse of the same cursor "C_SEQ" across two complete discoveries MUST succeed both times
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"other_1\"}],\"nextCursor\":\"C_SEQ\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_SEQ\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"tool_seq\"}]}}");
        assertTrue(invokeToolAndGetText(handler, 3, "tool_seq", payload).contains("handle_id: "));

        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"tools\":[{\"name\":\"other_2\"}],\"nextCursor\":\"C_SEQ\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_SEQ\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"tools\":[{\"name\":\"tool_seq\"}]}}");
        assertTrue(invokeToolAndGetText(handler, 6, "tool_seq", payload).contains("handle_id: "));

        // 2. Fill capacity (2 active chains: C_EV1, C_EV2), then trigger conservative eviction with a 3rd chain C_FRESH
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":10,\"result\":{\"tools\":[{\"name\":\"tool_evicted\"}],\"nextCursor\":\"C_EV1\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":11,\"result\":{\"tools\":[{\"name\":\"tool_evicted\"}],\"nextCursor\":\"C_EV2\"}}");
        // 3rd concurrent chain evicts C_EV1 & C_EV2 -> both MUST be invalidated and marked ambiguous!
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":12,\"result\":{\"tools\":[{\"name\":\"other_3\"}],\"nextCursor\":\"C_FRESH\"}}");

        // Attempting to continue evicted C_EV1 OR re-emitting C_EV1 in the same generation MUST NOT publish tool_evicted
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_EV1\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":13,\"result\":{\"tools\":[{\"name\":\"tool_evicted\"}]}}");
        assertFalse(invokeToolAndGetText(handler, 14, "tool_evicted", payload).contains("handle_id: "));

        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":15,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":15,\"result\":{\"tools\":[{\"name\":\"tool_evicted\"}],\"nextCursor\":\"C_EV1\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":16,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_EV1\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":16,\"result\":{\"tools\":[{\"name\":\"tool_evicted\"}]}}");
        assertFalse(invokeToolAndGetText(handler, 17, "tool_evicted", payload).contains("handle_id: "));

        // Legitimate fresh chain C_FRESH completes and publishes cleanly!
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":18,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_FRESH\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":18,\"result\":{\"tools\":[{\"name\":\"tool_fresh\"}]}}");
        assertTrue(invokeToolAndGetText(handler, 19, "tool_fresh", payload).contains("handle_id: "));
        assertFalse(invokeToolAndGetText(handler, 20, "tool_evicted", payload).contains("handle_id: "));

        // 3. After tools/list_changed (new generation), even C_EV1 can be cleanly used again
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":21,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":21,\"result\":{\"tools\":[{\"name\":\"other_4\"}],\"nextCursor\":\"C_EV1\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":22,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_EV1\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":22,\"result\":{\"tools\":[{\"name\":\"tool_gen2\"}]}}");
        assertTrue(invokeToolAndGetText(handler, 23, "tool_gen2", payload).contains("handle_id: "));
    }

    @Test
    void cs003LegitimateClosedFieldsDoNotSwallowAdjacentEvidenceWhileUnclosedFailClosed(@TempDir Path tmp) throws Exception {
        Path statsPath = tmp.resolve("cs003-fidelity-controls.jsonl");
        RedactionEngine redactor = new RedactionEngine();
        ShieldConfig cfg = strictConfig(statsPath, Set.of("get_logs"), false);
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, redactor, new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(List.of("com.erp.")), new StatsLogger(statsPath), "s-cs003-fid", "u-1"
        );

        String sample = String.join("\n",
                "L1 password=\"null\" Caused by: java.sql.SQLTimeoutException: pool exhausted",
                "L2 token=\"ok\" ORDER_BUSINESS_EVIDENCE_101",
                "L3 secret='' status=healthy",
                "L4 password=\"FRAG_VALID_SECRET_88\" Caused by: java.lang.IllegalStateException: biz_after_secret",
                "L5 token=\"FRAG_TRUE_UNCLOSED_1 FRAG_TRUE_UNCLOSED_2",
                "L6 \tat com.erp.order.OrderService.place(OrderService.java:305)"
        );

        RedactionEngine.RedactionResult res = redactor.redactText(sample);
        String out = res.redactedText();
        // Genuine secrets (closed and genuinely unclosed) MUST be redacted
        assertFalse(out.contains("FRAG_VALID_SECRET_88"));
        assertFalse(out.contains("FRAG_TRUE_UNCLOSED_1"));
        assertFalse(out.contains("FRAG_TRUE_UNCLOSED_2"));
        // Legitimate closed fields and adjacent business evidence MUST NOT be swallowed!
        assertTrue(out.contains("password=\"null\" Caused by: java.sql.SQLTimeoutException: pool exhausted"));
        assertTrue(out.contains("token=\"ok\" ORDER_BUSINESS_EVIDENCE_101"));
        assertTrue(out.contains("secret='' status=healthy"));
        assertTrue(out.contains("Caused by: java.lang.IllegalStateException: biz_after_secret"));
        assertTrue(out.contains("OrderService.java:305"));
        assertEquals(6, out.split("\n", -1).length);

        // Verify full compressed summary + read_chunk line-number fidelity
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"get_logs\",\"inputSchema\":{\"type\":\"object\"}}]}}");
        StringBuilder big = new StringBuilder();
        for (int i = 1; i <= 25; i++) {
            big.append("2026-12-28 INFO pad ").append(i).append(" ").append("p".repeat(30)).append("\n");
        }
        big.append(sample);

        String summary = invokeToolAndGetText(handler, 2, "get_logs", big.toString());
        assertTrue(summary.contains("Caused by: java.sql.SQLTimeoutException: pool exhausted"));
        assertTrue(summary.contains("Caused by: java.lang.IllegalStateException: biz_after_secret"));
        assertFalse(summary.contains("FRAG_VALID_SECRET_88"));
        assertFalse(summary.contains("FRAG_TRUE_UNCLOSED_1"));

        String handleId = summary.lines().filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow()
                .substring("handle_id: ".length()).trim();
        String chunk = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"" + handleId + "\",\"start_line\":26,\"limit\":6}}}"
        ).respondToClient();
        assertTrue(chunk.contains("L26: L1 password=\\\"null\\\" Caused by: java.sql.SQLTimeoutException: pool exhausted"));
        assertTrue(chunk.contains("L27: L2 token=\\\"ok\\\" ORDER_BUSINESS_EVIDENCE_101"));
        assertTrue(chunk.contains("L31: L6"));
        assertFalse(chunk.contains("FRAG_TRUE_UNCLOSED_2"));
    }

    @Test
    void cs004FullCapacitySaturationRecoveryAdvancesGenerationAndRejectsStaleInFlight() throws Exception {
        ShieldConfig cfg = new ShieldConfig(
                true, false, 128,
                Set.of(), Set.of(), Set.of("tool_stale", "tool_recovered", "tool_post_multi"),
                "shield_", 900L, 1024 * 1024L,
                List.of("com.erp."), null
        );
        // maxActivePaginationChains = 1 -> ambiguousCursors cap = 4 -> triggers full paginationCapacityExhausted cleanly
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, new RedactionEngine(), new EvidenceStore(900L, 1024 * 1024L),
                new JvmLogCompressor(cfg.businessPackagePrefixes()), new StatsLogger(null), "s-cs004-sat", "up-1", 1
        );
        String payload = "2026-12-28 INFO filler line\n".repeat(40);
        long genBefore = handler.getCatalogGeneration();

        // 1. Start an early in-flight tools/list (id=1) BEFORE saturation that will return LATE
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");

        // 2. Drive 6 concurrent page-1 responses to exhaust both activePaginationChains (cap=1) and ambiguousCursors (cap=4)
        for (int i = 10; i < 16; i++) {
            handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":" + i + ",\"method\":\"tools/list\",\"params\":{}}");
            handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":" + i + ",\"result\":{\"tools\":[{\"name\":\"tool_stale\"}],\"nextCursor\":\"C_SAT_" + i + "\"}}");
        }

        // While saturated, multi-page chain MUST NOT publish
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":20,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_SAT_15\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":20,\"result\":{\"tools\":[{\"name\":\"tool_stale\"}]}}");
        assertFalse(invokeToolAndGetText(handler, 21, "tool_stale", payload).contains("handle_id: "));

        // 3. Clean single-page tools/list recovery MUST advance catalogGeneration and publish tool_recovered
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":30,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":30,\"result\":{\"tools\":[{\"name\":\"tool_recovered\"}]}}");
        assertTrue(handler.getCatalogGeneration() > genBefore, "Saturation recovery must advance catalogGeneration");
        assertTrue(invokeToolAndGetText(handler, 31, "tool_recovered", payload).contains("handle_id: "));

        // 4. Stale pre-saturation in-flight tools/list (id=1) now arrives -> MUST NOT overwrite or mix into recovered catalog!
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"tool_stale\"}]}}");
        assertFalse(invokeToolAndGetText(handler, 32, "tool_stale", payload).contains("handle_id: "));
        assertTrue(invokeToolAndGetText(handler, 33, "tool_recovered", payload).contains("handle_id: "));

        // 5. Fresh multi-page discovery in the new generation succeeds cleanly
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":40,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":40,\"result\":{\"tools\":[{\"name\":\"other_post\"}],\"nextCursor\":\"C_POST_1\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":41,\"method\":\"tools/list\",\"params\":{\"cursor\":\"C_POST_1\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":41,\"result\":{\"tools\":[{\"name\":\"tool_post_multi\"}]}}");
        assertTrue(invokeToolAndGetText(handler, 42, "tool_post_multi", payload).contains("handle_id: "));
    }

    @Test
    void cs003PartialEncodingUnitTruncationAndLegitimateFieldFidelityAcrossEgress() throws Exception {
        RedactionEngine engine = new RedactionEngine();

        // 1. Synthetic secrets truncated at partial encoding units across DQ, SQ, and escaped JSON
        String[] truncatedInputs = {
                "password=\"fake_dq_trunc_987\\",
                "password=\"fake_dq_uni_987\\u00",
                "password=\"fake_dq_pct_987%2",
                "password=\"fake_dq_sur_987\uD83D",
                "token='fake_sq_trunc_987\\",
                "\\\"password\\\":\\\"fake_ej_trunc_987",
                "\\\"password\\\":\\\"fake_ej_mid_987\\",
                "\\\"password\\\":\\\"fake_ej_uni_987\\\\u00"
        };
        String[] secretFrags = {
                "fake_dq_trunc_987", "fake_dq_uni_987", "fake_dq_pct_987", "fake_dq_sur_987",
                "fake_sq_trunc_987", "fake_ej_trunc_987", "fake_ej_mid_987", "fake_ej_uni_987"
        };
        for (int i = 0; i < truncatedInputs.length; i++) {
            String out = engine.redactText(truncatedInputs[i]).redactedText();
            assertFalse(out.contains(secretFrags[i]), "Truncated secret leaked for case " + i + ": " + out);
            assertTrue(out.contains("[REDACTED:KV_SECRET]"), "Expected KV_SECRET redaction for case " + i + ": " + out);
        }

        // 2. Negative controls: legitimate closed short/null fields + adjacent business evidence MUST stay intact
        String closedNeg = "password=\"null\" token=\"ok\" \\\"password\\\":\\\"null\\\", \\\"token\\\":\\\"ok\\\" detail=\"Caused by: java.sql.SQLTimeoutException: pool-9\"";
        String closedNegOut = engine.redactText(closedNeg).redactedText();
        assertEquals(closedNeg, closedNegOut, "Legitimate closed fields and adjacent evidence must not be altered");

        // 3. Positive control: closed escaped-JSON secret redacts ONLY the secret, preserving adjacent evidence
        String closedPos = "\\\"password\\\":\\\"fake_ej_closed_777\\\", \\\"cause\\\":\\\"Caused by: IllegalStateException: db-lock\\\"";
        String closedPosOut = engine.redactText(closedPos).redactedText();
        assertFalse(closedPosOut.contains("fake_ej_closed_777"));
        assertTrue(closedPosOut.contains("[REDACTED:KV_SECRET]"));
        assertTrue(closedPosOut.contains("Caused by: IllegalStateException: db-lock"));

        // 4. Multi-egress verification: compressed tools/call + shield_read_chunk (1-to-1 lines), error/_meta, and stderr
        StringBuilder logPayload = new StringBuilder();
        logPayload.append("2026-12-29 WARN config password=\"fake_line1_trunc_987\\\n");
        logPayload.append("2026-12-29 ERROR \\\"password\\\":\\\"fake_line2_ej_987\\\n");
        logPayload.append("2026-12-29 INFO password=\"null\" \\\"password\\\":\\\"ok\\\" Caused by: java.lang.OutOfMemoryError: heap-cs003\n");
        for (int i = 0; i < 60; i++) {
            logPayload.append("2026-12-29 INFO filler line ").append(i).append(" padding_for_compression_threshold\n");
        }

        ShieldConfig cfg = strictConfig(null, Set.of("get_logs"), true);
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, engine, new EvidenceStore(300, 1024 * 1024),
                new JvmLogCompressor(List.of("com.example.")),
                new StatsLogger(null), "sess-cs003-enc", "up-cs003-enc"
        );
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-11-25\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"get_logs\"}]}}");

        String summary = invokeToolAndGetText(handler, 3, "get_logs", logPayload.toString());
        assertTrue(summary.contains("handle_id: "), "Expected compressed summary");
        assertFalse(summary.contains("fake_line1_trunc_987"));
        assertFalse(summary.contains("fake_line2_ej_987"));
        assertTrue(summary.contains("OutOfMemoryError: heap-cs003"));

        String handleId = summary.lines().filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow()
                .substring("handle_id: ".length()).trim();
        McpProtocolHandler.Action chunkAct = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"" + handleId + "\",\"start_line\":1,\"end_line\":3}}}"
        );
        String chunkText = mapper.readTree(chunkAct.respondToClient()).path("result").path("content").get(0).path("text").asText();
        assertFalse(chunkText.contains("fake_line1_trunc_987"));
        assertFalse(chunkText.contains("fake_line2_ej_987"));
        assertTrue(chunkText.contains("1: 2026-12-29 WARN config password=\"[REDACTED:KV_SECRET]"));
        assertTrue(chunkText.contains("2: 2026-12-29 ERROR \\\"password\\\":\\\"[REDACTED:KV_SECRET]"));
        assertTrue(chunkText.contains("3: 2026-12-29 INFO password=\"null\" \\\"password\\\":\\\"ok\\\" Caused by: java.lang.OutOfMemoryError: heap-cs003"));

        // error.message + _meta egress
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"get_logs\",\"arguments\":{}}}");
        String errResp = handler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":5,\"error\":{\"code\":-32000,\"message\":\"password=\\\"fake_err_trunc_987\\\\\"},\"_meta\":{\"note\":\"\\\"password\\\":\\\"null\\\" Caused by: EgressKeep\"}}"
        ).respondToClient();
        assertFalse(errResp.contains("fake_err_trunc_987"));
        assertTrue(errResp.contains("[REDACTED:KV_SECRET]"));
        assertTrue(errResp.contains("Caused by: EgressKeep"));

        // stderr streaming egress
        RedactionEngine.StreamingLineRedactor streamRedactor = engine.newStreamingLineRedactor();
        String stderrOut = streamRedactor.redactStreamLine("password=\"fake_stderr_trunc_987\\");
        assertFalse(stderrOut.contains("fake_stderr_trunc_987"));
        assertTrue(stderrOut.contains("[REDACTED:KV_SECRET]"));
        String stderrNext = streamRedactor.redactStreamLine("password=\"null\" Caused by: StderrKeep");
        assertEquals("password=\"null\" Caused by: StderrKeep", stderrNext);
    }

    @Test
    void cs006ChunkSplitInvarianceAndBoundedLabelCapPositiveAndNegativeControls() {
        RedactionEngine engine = new RedactionEngine();
        int[] chunkSizes = {1, 3, 7, 19, 64, 128, 256, 10000};

        // Case 1 (Negative control): lookalike "PRIVATE KEYWORD" split across every possible chunk size -> NEVER enters PEM block
        String keywordLine = "X".repeat(80) + "-----BEGIN RSA PRIVATE KEYWORD-----" + "Y".repeat(80);
        assertFalse(runWholeLineState(engine, keywordLine));
        for (int size : chunkSizes) {
            RedactionEngine.StreamingLineRedactor r = engine.newStreamingLineRedactor();
            runChunkedLine(r, keywordLine, size);
            assertFalse(r.isInPrivateKeyBlock(), "Lookalike KEYWORD falsely entered PEM state at chunkSize=" + size);
            assertEquals("Caused by: safe_after_keyword", r.redactStreamLine("Caused by: safe_after_keyword"));
        }

        // Case 2 (Positive control): complete BEGIN..END followed by truncated EOL BEGIN on same line -> enters PEM identically for all splits
        String completeThenTruncBegin = "A".repeat(70) + "-----BEGIN RSA PRIVATE KEY-----BODY-----END RSA PRIVATE KEY----- "
                + "B".repeat(70) + "-----BEGIN EC PRIVATE KEY---";
        assertTrue(runWholeLineState(engine, completeThenTruncBegin));
        for (int size : chunkSizes) {
            RedactionEngine.StreamingLineRedactor r = engine.newStreamingLineRedactor();
            runChunkedLine(r, completeThenTruncBegin, size);
            assertTrue(r.isInPrivateKeyBlock(), "Truncated EOL BEGIN missed at chunkSize=" + size);
            assertEquals("[REDACTED:PRIVATE_KEY:LINE_2]", r.redactStreamLine("FAKE_SECRET_BODY_LINE"));
            assertEquals("[REDACTED:PRIVATE_KEY:LINE_3]", r.redactStreamLine("-----END EC PRIVATE KEY-----"));
            assertFalse(r.isInPrivateKeyBlock());
            assertEquals("Caused by: safe_after_recovery", r.redactStreamLine("Caused by: safe_after_recovery"));
        }

        // Case 3 (Explicit cap boundary: prefix == MAX_PEM_LABEL_PREFIX_CHARS = 64 -> recognized & closed identically)
        String maxPrefix = "A".repeat(RedactionEngine.MAX_PEM_LABEL_PREFIX_CHARS - 1) + " ";
        String atCapLine = "P".repeat(40) + "-----BEGIN " + maxPrefix + "PRIVATE KEY-----BODY-----END " + maxPrefix + "PRIVATE KEY-----" + "Q".repeat(40);
        assertFalse(runWholeLineState(engine, atCapLine));
        for (int size : chunkSizes) {
            RedactionEngine.StreamingLineRedactor r = engine.newStreamingLineRedactor();
            runChunkedLine(r, atCapLine, size);
            assertFalse(r.isInPrivateKeyBlock(), "At-cap complete PEM block failed to close at chunkSize=" + size);
            assertEquals("Caused by: safe_at_cap", r.redactStreamLine("Caused by: safe_at_cap"));
        }

        // Case 4 (Over-cap boundary: prefix == MAX_PEM_LABEL_PREFIX_CHARS + 1 = 65 -> deterministic non-match across all splits)
        String overCapPrefix = "A".repeat(RedactionEngine.MAX_PEM_LABEL_PREFIX_CHARS) + " ";
        String overCapLine = "P".repeat(40) + "-----BEGIN " + overCapPrefix + "PRIVATE KEY-----";
        assertFalse(runWholeLineState(engine, overCapLine));
        for (int size : chunkSizes) {
            RedactionEngine.StreamingLineRedactor r = engine.newStreamingLineRedactor();
            runChunkedLine(r, overCapLine, size);
            assertFalse(r.isInPrivateKeyBlock(), "Over-cap prefix must behave identically across splits at chunkSize=" + size);
        }
    }

    private static boolean runWholeLineState(RedactionEngine engine, String line) {
        RedactionEngine.StreamingLineRedactor r = engine.newStreamingLineRedactor();
        r.redactStreamLine(line);
        return r.isInPrivateKeyBlock();
    }

    private static void runChunkedLine(RedactionEngine.StreamingLineRedactor redactor, String line, int chunkSize) {
        RedactionEngine.StreamingLineRedactor.OversizedLinePemTracker tracker = redactor.beginOversizedLineScan();
        for (int i = 0; i < line.length(); i += chunkSize) {
            tracker.acceptChunk(line.substring(i, Math.min(line.length(), i + chunkSize)));
        }
        tracker.finishLine();
    }

    @Test
    void cs003UnifiedKeyConsistencyAcrossStructuredEncodedAndNestedTextEgress() throws Exception {
        RedactionEngine engine = new RedactionEngine();

        // 1. Structured JSON path: keys previously missing from SENSITIVE_JSON_KEY (csrf_token, oauth_token, bearer_token)
        //    and keys shared with text (x-api-key, credentials, authorization, cookie) MUST all be redacted identically
        var structNode = mapper.readTree(
                "{\"x-api-key\":\"fake_st_101\",\"credentials\":\"fake_st_102\",\"csrf_token\":\"fake_st_103\",\"oauth_token\":\"fake_st_104\",\"bearer_token\":\"fake_st_105\",\"cause\":\"Caused by: StructuredKeep\"}"
        );
        int structCount = engine.redactJsonTree(structNode);
        assertEquals(5, structCount);
        String structJson = mapper.writeValueAsString(structNode);
        for (String frag : List.of("fake_st_101", "fake_st_102", "fake_st_103", "fake_st_104", "fake_st_105")) {
            assertFalse(structJson.contains(frag), "Structured JSON leaked " + frag);
        }
        assertTrue(structJson.contains("Caused by: StructuredKeep"));

        // 2. Raw nested JSON literal in text + escaped JSON + URL-encoded KV/JSON (complete AND truncated)
        String[] encodedInputs = {
                "{\"x-api-key\":\"fake_lit_101\",\"credentials\":\"fake_lit_102\",\"csrf_token\":\"fake_lit_103\",\"cause\":\"Caused by: NestedKeep\"}",
                "{\"x-api-key\":\"fake_lit_trunc_104\\",
                "\\\"credentials\\\":\\\"fake_esc_101\\\", \\\"x-api-key\\\":\\\"fake_esc_trunc_102\\",
                "x-api-key%3Dfake_url_101&cause=UrlKeep",
                "%22credentials%22%3A%22fake_url_102%22,%22cause%22%3A%22UrlJsonKeep%22",
                "%22authorization%22%3A%22fake_url_trunc_103%2",
                "credentials=\"fake_kv_101\" x-api-key=fake_kv_102 Caused by: KvKeep"
        };
        String[] secretFrags = {
                "fake_lit_101", "fake_lit_102", "fake_lit_103", "fake_lit_trunc_104",
                "fake_esc_101", "fake_esc_trunc_102", "fake_url_101", "fake_url_102",
                "fake_url_trunc_103", "fake_kv_101", "fake_kv_102"
        };
        StringBuilder combinedOut = new StringBuilder();
        for (String in : encodedInputs) {
            combinedOut.append(engine.redactText(in).redactedText()).append('\n');
        }
        String allOut = combinedOut.toString();
        for (String frag : secretFrags) {
            assertFalse(allOut.contains(frag), "Nested/encoded representation leaked " + frag + " in: " + allOut);
        }
        assertTrue(allOut.contains("Caused by: NestedKeep"));
        assertTrue(allOut.contains("cause=UrlKeep"));
        assertTrue(allOut.contains("UrlJsonKeep"));
        assertTrue(allOut.contains("Caused by: KvKeep"));

        // 3. Negative controls: legitimate closed benign values + adjacent evidence MUST stay intact across all encodings
        String[] negControls = {
                "{\"credentials\":\"null\",\"x-api-key\":\"ok\",\"cause\":\"Caused by: BenignNested\"}",
                "password%3Dnull&x-api-key%3Dok&cause=BenignUrl",
                "%22credentials%22%3A%22null%22,%22cause%22%3A%22BenignUrlJson%22"
        };
        for (String neg : negControls) {
            assertEquals(neg, engine.redactText(neg).redactedText(), "Benign negative control altered: " + neg);
        }

        // 4. Multi-egress verification (compressed tools/call + shield_read_chunk 1-to-1 lines, error/_meta, stderr)
        StringBuilder logPayload = new StringBuilder();
        logPayload.append("2026-12-29 WARN nested={\"x-api-key\":\"fake_eg_101\",\"cause\":\"Caused by: Line1Keep\"}\n");
        logPayload.append("2026-12-29 WARN url=credentials%3Dfake_eg_102&cause=Line2Keep\n");
        logPayload.append("2026-12-29 ERROR {\"credentials\":\"null\"} Caused by: java.sql.SQLTimeoutException: cs003-consistent\n");
        for (int i = 0; i < 60; i++) {
            logPayload.append("2026-12-29 INFO filler line ").append(i).append(" padding_for_compression_threshold\n");
        }
        ShieldConfig cfg = strictConfig(null, Set.of("get_logs"), true);
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, engine, new EvidenceStore(300, 1024 * 1024),
                new JvmLogCompressor(List.of("com.example.")),
                new StatsLogger(null), "sess-cs003-consist", "up-cs003-consist"
        );
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-11-25\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"get_logs\"}]}}");

        String summary = invokeToolAndGetText(handler, 3, "get_logs", logPayload.toString());
        assertFalse(summary.contains("fake_eg_101"));
        assertFalse(summary.contains("fake_eg_102"));
        assertTrue(summary.contains("SQLTimeoutException: cs003-consistent"));

        String handleId = summary.lines().filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow()
                .substring("handle_id: ".length()).trim();
        McpProtocolHandler.Action chunkAct = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"" + handleId + "\",\"start_line\":1,\"end_line\":3}}}"
        );
        String chunkText = mapper.readTree(chunkAct.respondToClient()).path("result").path("content").get(0).path("text").asText();
        assertFalse(chunkText.contains("fake_eg_101"));
        assertFalse(chunkText.contains("fake_eg_102"));
        assertTrue(chunkText.contains("1: 2026-12-29 WARN nested={\"x-api-key\":\"[REDACTED:KV_SECRET]\",\"cause\":\"Caused by: Line1Keep\"}"));
        assertTrue(chunkText.contains("2: 2026-12-29 WARN url=credentials%3D[REDACTED:KV_SECRET]&cause=Line2Keep"));
        assertTrue(chunkText.contains("3: 2026-12-29 ERROR {\"credentials\":\"null\"} Caused by: java.sql.SQLTimeoutException: cs003-consistent"));
    }

    @Test
    void cs006AdjacentMultiTransitionsIntermediateTraceAndNextLineFidelity() {
        RedactionEngine engine = new RedactionEngine();
        int[] chunkSizes = {1, 2, 3, 5, 7, 13, 31, 64, 128, 256, 10000};

        // Case 1: Zero-gap 4 adjacent transitions starting from false -> [true, false, true, false], final=false
        String fourAdj = "-----BEGIN RSA PRIVATE KEY----------END RSA PRIVATE KEY----------BEGIN EC PRIVATE KEY----------END EC PRIVATE KEY-----";
        assertChunkTraceMatchesWholeLine(engine, false, fourAdj, List.of(true, false, true, false), false, chunkSizes);

        // Case 2: Zero-gap 5 adjacent transitions ending in truncated EOL BEGIN -> [true, false, true, false, true], final=true
        String fiveAdjEol = "-----BEGIN RSA PRIVATE KEY----------END RSA PRIVATE KEY----------BEGIN EC PRIVATE KEY----------END EC PRIVATE KEY----------BEGIN RSA PRIVATE KEY---";
        assertChunkTraceMatchesWholeLine(engine, false, fiveAdjEol, List.of(true, false, true, false, true), true, chunkSizes);

        // Case 3: Starting IN block (true): adjacent END + BEGIN + END -> [false, true, false], final=false
        String exitReenterExit = "-----END RSA PRIVATE KEY----------BEGIN EC PRIVATE KEY----------END EC PRIVATE KEY-----";
        assertChunkTraceMatchesWholeLine(engine, true, exitReenterExit, List.of(false, true, false), false, chunkSizes);

        // Case 4: Starting IN block (true): adjacent END + BEGIN + END + BEGIN -> [false, true, false, true], final=true
        String exitReenterExitReenter = "-----END RSA PRIVATE KEY----------BEGIN EC PRIVATE KEY----------END EC PRIVATE KEY----------BEGIN RSA PRIVATE KEY-----";
        assertChunkTraceMatchesWholeLine(engine, true, exitReenterExitReenter, List.of(false, true, false, true), true, chunkSizes);

        // Case 5 (Negative control): Lookalike KEYWORD flanking real BEGIN+END -> [true, false], final=false
        String flankedLookalike = "-----BEGIN RSA PRIVATE KEYWORD----------BEGIN RSA PRIVATE KEY----------END RSA PRIVATE KEY----------BEGIN EC PRIVATE KEYWORD-----";
        assertChunkTraceMatchesWholeLine(engine, false, flankedLookalike, List.of(true, false), false, chunkSizes);

        // Case 6: Staying IN block across an oversized body line increments privateKeyLineIndex identically to whole-line
        RedactionEngine.StreamingLineRedactor wholeStay = engine.newStreamingLineRedactor();
        wholeStay.redactStreamLine("-----BEGIN RSA PRIVATE KEY-----");
        wholeStay.redactStreamLine("BODY_ONLY_LINE_NO_TRANSITION".repeat(15));
        int expectedLineIdx = wholeStay.getPrivateKeyLineIndex();

        for (int size : chunkSizes) {
            RedactionEngine.StreamingLineRedactor chunkStay = engine.newStreamingLineRedactor();
            chunkStay.redactStreamLine("-----BEGIN RSA PRIVATE KEY-----");
            runChunkedLine(chunkStay, "BODY_ONLY_LINE_NO_TRANSITION".repeat(15), size);
            assertTrue(chunkStay.isInPrivateKeyBlock());
            assertEquals(expectedLineIdx, chunkStay.getPrivateKeyLineIndex(), "Line index drift at chunkSize=" + size);
            assertEquals("[REDACTED:PRIVATE_KEY:LINE_3]", chunkStay.redactStreamLine("-----END RSA PRIVATE KEY-----"));
            assertEquals("Caused by: safe_after_stay", chunkStay.redactStreamLine("Caused by: safe_after_stay"));
        }
    }

    private static void assertChunkTraceMatchesWholeLine(
            RedactionEngine engine,
            boolean startInBlock,
            String line,
            List<Boolean> expectedTrace,
            boolean expectedFinalState,
            int[] chunkSizes
    ) {
        // Whole-line reference
        RedactionEngine.StreamingLineRedactor whole = engine.newStreamingLineRedactor();
        if (startInBlock) {
            whole.redactStreamLine("-----BEGIN RSA PRIVATE KEY-----");
        }
        List<Boolean> wholeTrace = new ArrayList<>();
        whole.setStateTransitionObserver(wholeTrace::add);
        whole.redactStreamLine(line);
        assertEquals(expectedTrace, wholeTrace, "Whole-line intermediate trace mismatch");
        assertEquals(expectedFinalState, whole.isInPrivateKeyBlock(), "Whole-line final state mismatch");

        // Every chunk size must produce IDENTICAL intermediate trace, final state, and next-line behavior
        for (int size : chunkSizes) {
            RedactionEngine.StreamingLineRedactor r = engine.newStreamingLineRedactor();
            if (startInBlock) {
                r.redactStreamLine("-----BEGIN RSA PRIVATE KEY-----");
            }
            List<Boolean> trace = new ArrayList<>();
            r.setStateTransitionObserver(trace::add);
            runChunkedLine(r, line, size);
            assertEquals(expectedTrace, trace, "Intermediate trace mismatch at chunkSize=" + size);
            assertEquals(expectedFinalState, r.isInPrivateKeyBlock(), "Final state mismatch at chunkSize=" + size);
            assertEquals(whole.getPrivateKeyLineIndex(), r.getPrivateKeyLineIndex(), "LineIndex mismatch at chunkSize=" + size);
            if (!expectedFinalState) {
                assertEquals("Caused by: normal_evidence_next", r.redactStreamLine("Caused by: normal_evidence_next"));
            } else {
                assertEquals("[REDACTED:PRIVATE_KEY:LINE_2]", r.redactStreamLine("FAKE_NEXT_SECRET_BODY"));
                assertEquals("[REDACTED:PRIVATE_KEY:LINE_3]", r.redactStreamLine("-----END RSA PRIVATE KEY-----"));
                assertEquals("Caused by: recovered_next_evidence", r.redactStreamLine("Caused by: recovered_next_evidence"));
            }
        }
    }

    @Test
    void cs003CompoundValuesDifferentialEquivalenceAcrossStructuredTextEncodedAndStrictEgress() throws Exception {
        RedactionEngine engine = new RedactionEngine();
        List<String> secretFrags = List.of("fake_obj_val_201", "987654", "fake_arr_el_202", "fake_arr_el_203");

        // 1. Differential equivalence: same protected compound object & array + benign sibling across 6 representations
        String rawJson = "{\"credentials\":{\"user\":\"svc\",\"val\":\"fake_obj_val_201\",\"pin\":987654,\"nested\":[\"fake_arr_el_202\"]},\"secret\":[\"fake_arr_el_203\"],\"cause\":\"Caused by: CompoundSiblingKeep\"}";

        // 1a. Structured JSON tree
        var tree = mapper.readTree(rawJson);
        assertTrue(engine.redactJsonTree(tree) >= 4);
        String structOut = mapper.writeValueAsString(tree);

        // 1b. Raw nested JSON literal in text
        String rawTextOut = engine.redactText("payload=" + rawJson).redactedText();

        // 1c. Escaped JSON in text
        String escapedJson = rawJson.replace("\"", "\\\"");
        String escapedOut = engine.redactText("escaped=" + escapedJson).redactedText();

        // 1d. Plain KV compound in text
        String plainKv = "credentials={\"user\":\"svc\",\"val\":\"fake_obj_val_201\",\"pin\":987654,\"nested\":[\"fake_arr_el_202\"]} secret=[\"fake_arr_el_203\"] cause=\"Caused by: CompoundSiblingKeep\"";
        String plainOut = engine.redactText(plainKv).redactedText();

        // 1e. URL-encoded compound in text
        String urlEnc = "%22credentials%22%3A%7B%22val%22%3A%22fake_obj_val_201%22%2C%22pin%22%3A987654%2C%22nested%22%3A%5B%22fake_arr_el_202%22%5D%7D%2C%22secret%22%3A%5B%22fake_arr_el_203%22%5D%2C%22cause%22%3A%22CompoundSiblingKeep%22";
        String urlOut = engine.redactText(urlEnc).redactedText();

        // 1f. Pretty-printed multi-line JSON compound in text (exact 1-to-1 line preservation)
        String prettyMulti = "{\n"
                + "  \"credentials\": {\n"
                + "    \"val\": \"fake_obj_val_201\",\n"
                + "    \"pin\": 987654,\n"
                + "    \"nested\": [\"fake_arr_el_202\"]\n"
                + "  },\n"
                + "  \"secret\": [\n"
                + "    \"fake_arr_el_203\"\n"
                + "  ],\n"
                + "  \"cause\": \"Caused by: CompoundSiblingKeep\"\n"
                + "}";
        String multiOut = engine.redactText(prettyMulti).redactedText();
        assertEquals(prettyMulti.split("\n", -1).length, multiOut.split("\n", -1).length, "Multi-line compound must preserve exact line count");

        for (String out : List.of(structOut, rawTextOut, escapedOut, plainOut, urlOut, multiOut)) {
            for (String frag : secretFrags) {
                assertFalse(out.contains(frag), "Compound secret leaked (" + frag + ") in: " + out);
            }
            assertTrue(out.contains("CompoundSiblingKeep"), "Benign sibling lost in: " + out);
        }

        // 2. Incomplete / truncated compound values fail closed without losing unrelated next-line evidence
        String truncMidString = "{\"credentials\":{\"user\":\"svc\",\"val\":\"fake_trunc_204\nCaused by: Line2AfterTrunc";
        String truncMidOut = engine.redactText(truncMidString).redactedText();
        assertFalse(truncMidOut.contains("fake_trunc_204"));
        assertTrue(truncMidOut.contains("[REDACTED:KV_SECRET_COMPOUND_UNCLOSED]"));
        assertTrue(truncMidOut.contains("\nCaused by: Line2AfterTrunc"));
        assertEquals(2, truncMidOut.split("\n", -1).length);

        String truncMulti = "\"credentials\": {\n  \"val\": \"fake_ml_trunc_205";
        String truncMultiOut = engine.redactText(truncMulti).redactedText();
        assertFalse(truncMultiOut.contains("fake_ml_trunc_205"));
        assertTrue(truncMultiOut.contains("[REDACTED:KV_SECRET_COMPOUND_UNCLOSED:LINE_1]"));
        assertTrue(truncMultiOut.contains("[REDACTED:KV_SECRET_COMPOUND_UNCLOSED:LINE_2]"));

        String truncUrl = "%22credentials%22%3A%7B%22val%22%3A%22fake_url_trunc_206";
        String truncUrlOut = engine.redactText(truncUrl).redactedText();
        assertFalse(truncUrlOut.contains("fake_url_trunc_206"));
        assertTrue(truncUrlOut.contains("[REDACTED:KV_SECRET_COMPOUND_UNCLOSED]"));

        // 3. Unsupported shapes (nesting > MAX_COMPOUND_NESTING_DEPTH and mismatched delimiters) fail closed explicitly
        String deepNested = "{\"credentials\":" + "{".repeat(RedactionEngine.MAX_COMPOUND_NESTING_DEPTH + 3)
                + "\"v\":\"fake_deep_207\"" + "}".repeat(RedactionEngine.MAX_COMPOUND_NESTING_DEPTH + 3) + "}";
        String deepOut = engine.redactText(deepNested).redactedText();
        assertFalse(deepOut.contains("fake_deep_207"));
        assertTrue(deepOut.contains("[REDACTED:KV_SECRET_COMPOUND_DEPTH_EXCEEDED]"));

        String mismatched = "{\"credentials\":{\"val\":\"fake_mismatch_208\"]}";
        String mismatchOut = engine.redactText(mismatched).redactedText();
        assertFalse(mismatchOut.contains("fake_mismatch_208"));
        assertTrue(mismatchOut.contains("[REDACTED:KV_SECRET_COMPOUND_UNCLOSED]"));

        // 4. Negative controls: benign empty compounds stay intact identically to structured JSON
        String emptyJson = "{\"credentials\":{},\"secret\":[],\"cause\":\"Caused by: EmptyCompoundKeep\"}";
        assertEquals(emptyJson, engine.redactText(emptyJson).redactedText());
        String emptyUrl = "%22credentials%22%3A%7B%7D,%22secret%22%3A%5B%5D,%22cause%22%3A%22EmptyUrlKeep%22";
        assertEquals(emptyUrl, engine.redactText(emptyUrl).redactedText());

        // 5. Strict egress verification: compressed tools/call + shield_read_chunk (1-to-1 lines), error/_meta, stderr
        StringBuilder logPayload = new StringBuilder();
        logPayload.append("2026-12-29 WARN ").append(rawJson).append("\n");
        logPayload.append("2026-12-29 WARN ").append(truncUrl).append("\n");
        logPayload.append("2026-12-29 ERROR ").append(emptyJson).append(" java.lang.IllegalStateException: cs003-compound-egress\n");
        for (int i = 0; i < 60; i++) {
            logPayload.append("2026-12-29 INFO filler line ").append(i).append(" padding_for_compression_threshold\n");
        }
        ShieldConfig cfg = strictConfig(null, Set.of("get_logs"), true);
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, engine, new EvidenceStore(300, 1024 * 1024),
                new JvmLogCompressor(List.of("com.example.")),
                new StatsLogger(null), "sess-cs003-comp", "up-cs003-comp"
        );
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-11-25\"}}");
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"get_logs\"}]}}");

        String summary = invokeToolAndGetText(handler, 3, "get_logs", logPayload.toString());
        for (String frag : List.of("fake_obj_val_201", "987654", "fake_arr_el_202", "fake_arr_el_203", "fake_url_trunc_206")) {
            assertFalse(summary.contains(frag));
        }
        assertTrue(summary.contains("cs003-compound-egress"));

        String handleId = summary.lines().filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow()
                .substring("handle_id: ".length()).trim();
        McpProtocolHandler.Action chunkAct = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"" + handleId + "\",\"start_line\":1,\"end_line\":3}}}"
        );
        String chunkText = mapper.readTree(chunkAct.respondToClient()).path("result").path("content").get(0).path("text").asText();
        for (String frag : List.of("fake_obj_val_201", "987654", "fake_arr_el_202", "fake_arr_el_203", "fake_url_trunc_206")) {
            assertFalse(chunkText.contains(frag));
        }
        assertTrue(chunkText.contains("1: 2026-12-29 WARN {\"credentials\":[REDACTED:KV_SECRET_COMPOUND],\"secret\":[REDACTED:KV_SECRET_COMPOUND],\"cause\":\"Caused by: CompoundSiblingKeep\"}"));
        assertTrue(chunkText.contains("2: 2026-12-29 WARN %22credentials%22%3A[REDACTED:KV_SECRET_COMPOUND_UNCLOSED]"));
        assertTrue(chunkText.contains("3: 2026-12-29 ERROR {\"credentials\":{},\"secret\":[],\"cause\":\"Caused by: EmptyCompoundKeep\"} java.lang.IllegalStateException: cs003-compound-egress"));

        // error/_meta strict egress (structured + text compound)
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"get_logs\",\"arguments\":{}}}");
        String errResp = handler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":5,\"error\":{\"code\":-32000,\"message\":\"fail \\\"credentials\\\":{\\\"val\\\":\\\"fake_err_comp_209\\\"},\\\"cause\\\":\\\"ErrKeep\\\"\"},\"_meta\":{\"credentials\":{\"k\":\"fake_meta_comp_210\",\"n\":112233},\"note\":\"MetaKeep\"}}"
        ).respondToClient();
        assertFalse(errResp.contains("fake_err_comp_209"));
        assertFalse(errResp.contains("fake_meta_comp_210"));
        assertFalse(errResp.contains("112233"));
        assertTrue(errResp.contains("ErrKeep"));
        assertTrue(errResp.contains("MetaKeep"));

        // stderr streaming egress
        RedactionEngine.StreamingLineRedactor sr = engine.newStreamingLineRedactor();
        String stderrOut = sr.redactStreamLine("err " + rawJson);
        for (String frag : secretFrags) {
            assertFalse(stderrOut.contains(frag));
        }
        assertTrue(stderrOut.contains("CompoundSiblingKeep"));
    }

    @Test
    void cs003StreamingRedactorMultiLineCompoundStateBoundsAndChunkSplitInvariance() {
        RedactionEngine engine = new RedactionEngine();

        // 1. Multi-line JSON compound object + nested array + subsequent normal evidence recovery
        RedactionEngine.StreamingLineRedactor sr = engine.newStreamingLineRedactor();
        List<String> inputLines = List.of(
                "{",
                "  \"credentials\": {",
                "    \"val\": \"fake_stream_obj_301\",",
                "    \"nested\": [",
                "      \"fake_stream_arr_302\"",
                "    ]",
                "  },",
                "  \"cause\": \"Caused by: StreamCompoundRecovered\"",
                "}"
        );
        List<String> outLines = inputLines.stream().map(sr::redactStreamLine).toList();
        assertEquals(inputLines.size(), outLines.size());
        assertFalse(sr.isInCompoundBlock());
        assertNull(sr.getCompoundFailClosedTag());
        String joined = String.join("\n", outLines);
        assertFalse(joined.contains("fake_stream_obj_301"));
        assertFalse(joined.contains("fake_stream_arr_302"));
        assertTrue(outLines.get(1).contains("[REDACTED:KV_SECRET_COMPOUND:LINE_1]"));
        assertTrue(outLines.get(6).contains("[REDACTED:KV_SECRET_COMPOUND:LINE_6],"));
        assertEquals("  \"cause\": \"Caused by: StreamCompoundRecovered\"", outLines.get(7));

        // 2. Oversized line opening a compound block across varied chunk splits (including mid-header splits)
        String oversizedOpen = "X".repeat(120) + "\"credentials\": {\"a\": \"fake_chunk_303\"";
        for (int chunkSize : List.of(1, 3, 7, 13, 32, 64, 128)) {
            RedactionEngine.StreamingLineRedactor csr = engine.newStreamingLineRedactor();
            var tracker = csr.beginOversizedLineScan();
            for (int i = 0; i < oversizedOpen.length(); i += chunkSize) {
                tracker.acceptChunk(oversizedOpen.substring(i, Math.min(oversizedOpen.length(), i + chunkSize)));
            }
            tracker.finishLine();
            assertTrue(csr.isInCompoundBlock(), "Failed to enter compound block for chunkSize=" + chunkSize);
            assertEquals(1, csr.getCompoundDepth(), "Unexpected depth for chunkSize=" + chunkSize);
            String nextLine = csr.redactStreamLine("  \"b\": \"fake_chunk_next_304\"");
            assertFalse(nextLine.contains("fake_chunk_next_304"));
            assertTrue(nextLine.contains("[REDACTED:KV_SECRET_COMPOUND:LINE_"));
            String closeLine = csr.redactStreamLine("}, \"status\": \"RecoveredAfterChunk_" + chunkSize + "\"");
            assertFalse(csr.isInCompoundBlock());
            assertTrue(closeLine.contains("RecoveredAfterChunk_" + chunkSize));
        }

        // 3. Unsupported shapes (depth exceeded, char limit exceeded, mismatched delimiter) fail closed explicitly
        RedactionEngine.StreamingLineRedactor deepSr = engine.newStreamingLineRedactor();
        String d1 = deepSr.redactStreamLine("\"credentials\": " + "{".repeat(RedactionEngine.MAX_COMPOUND_NESTING_DEPTH + 2));
        String d2 = deepSr.redactStreamLine("  \"v\": \"fake_deep_stream_305\"");
        assertTrue(d1.contains("[REDACTED:KV_SECRET_COMPOUND_DEPTH_EXCEEDED:LINE_1]"));
        assertTrue(d2.contains("[REDACTED:KV_SECRET_COMPOUND_DEPTH_EXCEEDED:LINE_2]"));
        assertFalse(d2.contains("fake_deep_stream_305"));
        assertEquals("KV_SECRET_COMPOUND_DEPTH_EXCEEDED", deepSr.getCompoundFailClosedTag());

        RedactionEngine.StreamingLineRedactor mismatchSr = engine.newStreamingLineRedactor();
        mismatchSr.redactStreamLine("\"credentials\": {");
        String m2 = mismatchSr.redactStreamLine("  \"v\": \"fake_mismatch_306\"]");
        String m3 = mismatchSr.redactStreamLine("  \"after\": \"fake_mismatch_307\"");
        assertTrue(m2.contains("[REDACTED:KV_SECRET_COMPOUND_UNCLOSED:LINE_2]"));
        assertTrue(m3.contains("[REDACTED:KV_SECRET_COMPOUND_UNCLOSED:LINE_3]"));
        assertFalse(m2.contains("fake_mismatch_306"));
        assertFalse(m3.contains("fake_mismatch_307"));
        assertEquals("KV_SECRET_COMPOUND_UNCLOSED", mismatchSr.getCompoundFailClosedTag());
    }

    @Test
    void cs010InvalidDuplicateAndBoundedClientPendingPreserveOriginalCorrelationAndPagination() throws Exception {
        ShieldConfig cfg = new ShieldConfig(
                true, false, 64,
                Set.of("*"), Set.of(), Set.of("fetch_log"),
                "shield_", 60, 1024 * 1024, List.of("com.erp."), ""
        );
        RedactionEngine redactor = new RedactionEngine();
        EvidenceStore store = new EvidenceStore(60, 1024 * 1024);
        JvmLogCompressor compressor = new JvmLogCompressor(cfg.businessPackagePrefixes());
        StatsLogger stats = new StatsLogger(null);
        // Tight pending capacity (maxPendingClientCalls = 2) for deterministic saturation & recovery testing
        McpProtocolHandler handler = new McpProtocolHandler(cfg, redactor, store, compressor, stats, "s-cs010", "u-cs010", 16, 2);

        // 1. Invalid JSON-RPC ID types (boolean / object / array) rejected with -32600 without polluting pending or pagination
        for (String badId : List.of("true", "{\"k\":1}", "[1,2]")) {
            McpProtocolHandler.Action bad = handler.onClientMessage(
                    "{\"jsonrpc\":\"2.0\",\"id\":" + badId + ",\"method\":\"tools/list\",\"params\":{}}"
            );
            assertNull(bad.forwardToUpstream());
            assertNotNull(bad.respondToClient());
            assertTrue(bad.respondToClient().contains("-32600"), bad.respondToClient());
        }
        assertEquals(0, handler.pendingClientIds().size());
        assertEquals(0, handler.activePaginationChainCount());
        assertEquals(0, handler.inFlightCursorOwnerCount());

        // 2. Start legitimate multi-page tools/list (id=1), get page 1 with nextCursor="c1"
        McpProtocolHandler.Action p1Req = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}"
        );
        assertNotNull(p1Req.forwardToUpstream());
        McpProtocolHandler.Action p1Resp = handler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"fetch_log\"}],\"nextCursor\":\"c1\"}}"
        );
        assertNotNull(p1Resp.respondToClient());
        assertEquals(1, handler.activePaginationChainCount());

        // 3. Send legitimate page-2 continuation (id=2, cursor="c1") -> claims c1
        McpProtocolHandler.Action p2Req = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{\"cursor\":\"c1\"}}"
        );
        assertNotNull(p2Req.forwardToUpstream());
        assertEquals(1, handler.inFlightCursorOwnerCount());

        // 4. Duplicate in-flight id=2 MUST be rejected with -32600 WITHOUT overwriting id=2 or leaking pagination state
        McpProtocolHandler.Action dup = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_log\",\"arguments\":{}}}"
        );
        assertNull(dup.forwardToUpstream());
        assertTrue(dup.respondToClient().contains("-32600"), dup.respondToClient());
        assertEquals(1, handler.pendingClientIds().size());
        assertEquals(1, handler.inFlightCursorOwnerCount());

        // 5. Bidirectional same-ID isolation: server sends request id=2 while client id=2 is in-flight
        McpProtocolHandler.Action srvReq = handler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"roots/list\",\"params\":{}}"
        );
        assertNotNull(srvReq.respondToClient());
        McpProtocolHandler.Action cliRespToSrv = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"roots\":[]}}"
        );
        assertNotNull(cliRespToSrv.forwardToUpstream());
        assertEquals(1, handler.pendingClientIds().size()); // client id=2 still intact!

        // 6. Fill capacity (id=3 -> pending size 2), then id=4 rejected with -32029 without touching pagination
        assertNotNull(handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\",\"params\":{}}"
        ).forwardToUpstream());
        McpProtocolHandler.Action capReject = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\",\"params\":{}}"
        );
        assertNull(capReject.forwardToUpstream());
        assertTrue(capReject.respondToClient().contains("-32029"), capReject.respondToClient());
        assertEquals(2, handler.pendingClientIds().size());

        // 7. Complete out-of-order: id=3 completes, then id=2 completes page 2 -> catalog publishes & capacity recovers
        assertNotNull(handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{}}").respondToClient());
        McpProtocolHandler.Action p2Resp = handler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"other_tool\"}]}}"
        );
        assertNotNull(p2Resp.respondToClient());
        assertTrue(p2Resp.respondToClient().contains("shield_read_chunk"));
        assertEquals(0, handler.pendingClientIds().size());
        assertEquals(0, handler.inFlightCursorOwnerCount());

        // 8. Post-recovery request succeeds cleanly
        assertNotNull(handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"ping\",\"params\":{}}"
        ).forwardToUpstream());
        assertEquals(1, handler.pendingClientIds().size());
    }

    @Test
    void cs009FreezeAdmissionRejectsNewRequestsAndDrainsPendingAtomically() {
        ShieldConfig cfg = new ShieldConfig(
                true, false, 64,
                Set.of("*"), Set.of(), Set.of("fetch_log"),
                "shield_", 60, 1024 * 1024, List.of("com.erp."), ""
        );
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, new RedactionEngine(), new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(cfg.businessPackagePrefixes()), new StatsLogger(null), "s-cs009", "u-cs009"
        );
        assertNotNull(handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/list\",\"params\":{}}"
        ).forwardToUpstream());
        handler.freezeAdmission();
        assertFalse(handler.isAcceptingClientRequests());

        // New requests after freeze are rejected with -32099 and never registered
        McpProtocolHandler.Action rejected = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"ping\",\"params\":{}}"
        );
        assertNull(rejected.forwardToUpstream());
        assertTrue(rejected.respondToClient().contains("-32099"), rejected.respondToClient());
        assertEquals(List.of("n:10"), handler.pendingClientIds());

        // failAllPendingClientCalls drains id=10 exactly once and leaves pending & pagination empty
        List<String> drained = handler.failAllPendingClientCalls("shutdown");
        assertEquals(1, drained.size());
        assertTrue(drained.get(0).contains("\"id\":10"));
        assertTrue(drained.get(0).contains("-32099"));
        assertTrue(handler.pendingClientIds().isEmpty());
        assertEquals(0, handler.activePaginationChainCount());
        assertEquals(0, handler.inFlightCursorOwnerCount());
        assertTrue(handler.failAllPendingClientCalls("shutdown-again").isEmpty());
    }

    @Test
    void cs010UnifiedAdmissionRejectsDuplicateInFlightAcrossBothOrders() {
        ShieldConfig cfg = new ShieldConfig(
                true, false, 64,
                Set.of("*"), Set.of(), Set.of("fetch_log"),
                "shield_", 60, 1024 * 1024, List.of("com.erp."), ""
        );
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, new RedactionEngine(), new EvidenceStore(60, 1024 * 1024),
                new JvmLogCompressor(cfg.businessPackagePrefixes()), new StatsLogger(null),
                "s-cs010-both", "u-cs010-both", 16, 2
        );

        // Order A: upstream request id=1 in-flight -> duplicate virtual tool id=1 rejected with -32600
        assertNotNull(handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{}}"
        ).forwardToUpstream());
        McpProtocolHandler.VirtualToolAdmission dupVirtual = handler.admitVirtualToolCall(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"ev_x\"}}}"
        );
        assertTrue(dupVirtual.isVirtual());
        assertNull(dupVirtual.dispatch());
        assertTrue(dupVirtual.immediateErrorJson().contains("-32600"), dupVirtual.immediateErrorJson());
        assertEquals(1, handler.totalInFlightClientCount());

        // Order B: admit virtual tool id=2 -> now at unified capacity 2 (1 upstream + 1 virtual)
        McpProtocolHandler.VirtualToolAdmission vAdmitted = handler.admitVirtualToolCall(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"ev_x\"}}}"
        );
        assertNotNull(vAdmitted.dispatch());
        assertEquals(2, handler.totalInFlightClientCount());

        // While virtual id=2 is in-flight: duplicate upstream id=2 rejected (-32600) AND duplicate virtual id=2 rejected (-32600)
        McpProtocolHandler.Action dupUpstream = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\",\"params\":{}}"
        );
        assertNull(dupUpstream.forwardToUpstream());
        assertTrue(dupUpstream.respondToClient().contains("-32600"), dupUpstream.respondToClient());

        McpProtocolHandler.VirtualToolAdmission dupVirtual2 = handler.admitVirtualToolCall(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"ev_x\"}}}"
        );
        assertNull(dupVirtual2.dispatch());
        assertTrue(dupVirtual2.immediateErrorJson().contains("-32600"), dupVirtual2.immediateErrorJson());

        // Capacity overflow (id=3) rejected with -32029 for both upstream and virtual calls
        McpProtocolHandler.Action capUp = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\",\"params\":{}}"
        );
        assertNull(capUp.forwardToUpstream());
        assertTrue(capUp.respondToClient().contains("-32029"), capUp.respondToClient());

        McpProtocolHandler.VirtualToolAdmission capVirt = handler.admitVirtualToolCall(
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"ev_x\"}}}"
        );
        assertNull(capVirt.dispatch());
        assertTrue(capVirt.immediateErrorJson().contains("-32029"), capVirt.immediateErrorJson());

        // Bidirectional legal same-ID (server->client request id=2 + client->server response id=2) remains unaffected
        assertNotNull(handler.onUpstreamMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"roots/list\",\"params\":{}}"
        ).respondToClient());
        assertNotNull(handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"roots\":[]}}"
        ).forwardToUpstream());
        assertEquals(2, handler.totalInFlightClientCount());

        // Complete upstream id=1 and release virtual id=2 -> full recovery
        assertNotNull(handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}").respondToClient());
        handler.releaseVirtualToolId(vAdmitted.dispatch().idNode());
        assertEquals(0, handler.totalInFlightClientCount());
        assertNotNull(handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\",\"params\":{}}"
        ).forwardToUpstream());
        assertEquals(1, handler.totalInFlightClientCount());
    }

    @Test
    void cs011ProtocolHandlerEnforcesSummaryBudgetAndUncachedNoHandleContract(@TempDir Path tmp) throws Exception {
        // 1. Verify YAML config parses maxSummaryBytes
        Path cfgYaml = tmp.resolve("shield-cs011.yaml");
        Files.writeString(cfgYaml, """
                strictMode: true
                thresholdBytes: 1024
                cacheMaxBytes: 1048576
                maxSummaryBytes: 2048
                compressAllowlist:
                  - fetch_log
                """, java.nio.charset.StandardCharsets.UTF_8);
        ShieldConfig yamlCfg = ShieldConfig.loadYaml(cfgYaml);
        assertEquals(2048, yamlCfg.maxSummaryBytes());

        // 2. Dense repeated fault payload above threshold must stay <= maxSummaryBytes and < scrubbedBytes
        RedactionEngine redactor = new RedactionEngine();
        EvidenceStore store = new EvidenceStore(yamlCfg.cacheTtlSeconds(), yamlCfg.cacheMaxBytes());
        McpProtocolHandler handler = new McpProtocolHandler(
                yamlCfg, redactor, store,
                new JvmLogCompressor(yamlCfg.businessPackagePrefixes(), yamlCfg.maxSummaryBytes()),
                new StatsLogger(null), "s-cs011", "u-cs011"
        );
        // Observe tools/list catalog first
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"fetch_log\",\"inputSchema\":{\"type\":\"object\"}}]}}");

        StringBuilder denseLog = new StringBuilder();
        for (int i = 1; i <= 120; i++) {
            denseLog.append("java.lang.OutOfMemoryError: synthetic-heap-failure-").append(i)
                    .append(" detail=").append("a".repeat(120)).append("\n");
        }
        String rawPayload = denseLog.toString();
        int rawBytes = rawPayload.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;

        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_log\",\"arguments\":{}}}");
        com.fasterxml.jackson.databind.node.ObjectNode upstreamResp = new ObjectMapper().createObjectNode();
        upstreamResp.put("jsonrpc", "2.0");
        upstreamResp.put("id", 2);
        com.fasterxml.jackson.databind.node.ObjectNode resultObj = upstreamResp.putObject("result");
        resultObj.putArray("content").addObject().put("type", "text").put("text", rawPayload);

        String clientResp = handler.onUpstreamMessage(new ObjectMapper().writeValueAsString(upstreamResp)).respondToClient();
        String summary = new ObjectMapper().readTree(clientResp).path("result").path("content").get(0).path("text").asText();
        int summaryBytes = summary.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        assertTrue(summaryBytes <= 2048, "Protocol summary must respect maxSummaryBytes=2048, got " + summaryBytes);
        assertTrue(summaryBytes < rawBytes, "Protocol summary must be strictly smaller than source payload");
        assertTrue(summary.contains("L1: java.lang.OutOfMemoryError: synthetic-heap-failure-1"));
        assertTrue(summary.contains("Verify Evidence On Demand"));

        // 3. Over-capacity uncached response under tight budget must NEVER claim a readable handle
        ShieldConfig tightUncachedCfg = new ShieldConfig(
                true, false, 1024,
                Set.of(), Set.of(), Set.of("fetch_log"),
                "shield_", 900L, 512L,
                List.of("com.erp."), null, 700
        );
        EvidenceStore tinyStore = new EvidenceStore(tightUncachedCfg.cacheTtlSeconds(), tightUncachedCfg.cacheMaxBytes());
        McpProtocolHandler uncachedHandler = new McpProtocolHandler(
                tightUncachedCfg, redactor, tinyStore,
                new JvmLogCompressor(tightUncachedCfg.businessPackagePrefixes(), tightUncachedCfg.maxSummaryBytes()),
                new StatsLogger(null), "s-cs011-uc", "u-cs011-uc"
        );
        uncachedHandler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        uncachedHandler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"fetch_log\",\"inputSchema\":{\"type\":\"object\"}}]}}");
        uncachedHandler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_log\",\"arguments\":{}}}");

        String ucResp = uncachedHandler.onUpstreamMessage(new ObjectMapper().writeValueAsString(upstreamResp)).respondToClient();
        String ucSummary = new ObjectMapper().readTree(ucResp).path("result").path("content").get(0).path("text").asText();
        int ucBytes = ucSummary.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        assertTrue(ucBytes <= 700, "Uncached tight summary must stay <= 700 bytes, got " + ucBytes);
        assertTrue(ucSummary.contains("handle_id: NONE (OVER_CAPACITY)"));
        assertFalse(ucSummary.contains("Verify Evidence On Demand"));
        assertFalse(ucSummary.contains("shield_read_chunk"));
        assertFalse(ucSummary.contains("shield_search_output"));
    }

    @Test
    void cs015OpaqueHandleIdRedactionCompatibilityAndFullRoundTrip(@TempDir Path tmp) throws Exception {
        RedactionEngine redactor = new RedactionEngine();

        // 1. Prove old-style hex handles containing a CN_MOBILE digit run WERE mangled by egress redaction
        var oldMangled = redactor.redactText("handle_id: ev_a13812345678b9c0\n");
        assertTrue(oldMangled.redactionCount() > 0);
        assertTrue(oldMangled.redactedText().contains("[REDACTED:CN_MOBILE]"));

        // 2. Verify 10,000 generated opaque handles NEVER trigger any redaction rule
        for (int i = 0; i < 10_000; i++) {
            String h = EvidenceStore.defaultHandleIdGenerator();
            assertTrue(h.matches("^ev_[a-p]{20}$"), "Unexpected opaque handle format: " + h);
            var check = redactor.redactText("handle_id: " + h + "\n");
            assertEquals(0, check.redactionCount(), "Generated handle triggered redaction: " + h);
            assertEquals("handle_id: " + h + "\n", check.redactedText());
        }

        // 3. End-to-end McpProtocolHandler round-trip with deterministic handle supplier + final-byte stats check
        Path statsFile = tmp.resolve("cs015-stats.jsonl");
        ShieldConfig cfg = new ShieldConfig(
                true, false, 512,
                Set.of(), Set.of(), Set.of("fetch_log"),
                "shield_", 60L, 1024 * 1024L,
                List.of("com.erp."), statsFile.toString(), 4096
        );
        java.util.concurrent.atomic.AtomicReference<Instant> nowRef =
                new java.util.concurrent.atomic.AtomicReference<>(Instant.parse("2027-01-01T00:00:00Z"));
        Clock clock = new Clock() {
            @Override public java.time.ZoneId getZone() { return java.time.ZoneOffset.UTC; }
            @Override public Clock withZone(java.time.ZoneId zone) { return this; }
            @Override public Instant instant() { return nowRef.get(); }
        };
        String deterministicHandle = "ev_abcdefghijklmnopqrst";
        EvidenceStore store = new EvidenceStore(
                cfg.cacheTtlSeconds(), cfg.cacheMaxBytes(), clock,
                EvidenceStore.DEFAULT_MAX_QUERY_LENGTH,
                EvidenceStore.DEFAULT_SEARCH_STEP_BUDGET,
                EvidenceStore.DEFAULT_SEARCH_TIMEOUT_MS,
                () -> deterministicHandle
        );
        McpProtocolHandler handler = new McpProtocolHandler(
                cfg, redactor, store,
                new JvmLogCompressor(cfg.businessPackagePrefixes(), cfg.maxSummaryBytes()),
                new StatsLogger(statsFile), "sess-cs015", "up-cs015"
        );
        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"fetch_log\",\"inputSchema\":{\"type\":\"object\"}}]}}");

        StringBuilder log = new StringBuilder();
        for (int i = 1; i <= 40; i++) {
            log.append("2027-01-01 00:00:01 INFO [main] filler line ").append(i).append("\n");
        }
        log.append("java.lang.IllegalStateException: cs015-outer\n");
        log.append("    at com.erp.Service.call(Service.java:10)\n");
        log.append("Caused by: java.net.SocketTimeoutException: Read timed out after 45000ms\n");

        handler.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_log\",\"arguments\":{}}}");
        com.fasterxml.jackson.databind.node.ObjectNode upResp = new ObjectMapper().createObjectNode();
        upResp.put("jsonrpc", "2.0");
        upResp.put("id", 2);
        upResp.putObject("result").putArray("content").addObject().put("type", "text").put("text", log.toString());

        String clientResp = handler.onUpstreamMessage(new ObjectMapper().writeValueAsString(upResp)).respondToClient();
        String summaryText = new ObjectMapper().readTree(clientResp).path("result").path("content").get(0).path("text").asText();
        String extractedHandle = summaryText.lines()
                .filter(l -> l.startsWith("handle_id: "))
                .findFirst().orElseThrow()
                .substring("handle_id: ".length()).trim();
        assertEquals(deterministicHandle, extractedHandle, "Presented handle must match stored key verbatim");

        // Verify stats.jsonl recorded exact final post-redaction summary bytes
        String statsLine = Files.readString(statsFile).trim();
        int recordedOutBytes = new ObjectMapper().readTree(statsLine).path("outBytes").asInt();
        assertEquals(summaryText.getBytes(java.nio.charset.StandardCharsets.UTF_8).length, recordedOutBytes);

        // Verify shield_read_chunk & shield_search_output round-trip with exact line anchors
        String readReq = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"" + extractedHandle + "\",\"start_line\":41,\"limit\":3}}}";
        var readRes = handler.onClientMessage(readReq);
        var readNode = new ObjectMapper().readTree(readRes.respondToClient());
        assertFalse(readNode.path("result").path("isError").asBoolean(false));
        String chunkText = readNode.path("result").path("content").get(0).path("text").asText();
        assertTrue(chunkText.contains("L41: java.lang.IllegalStateException: cs015-outer"));
        assertTrue(chunkText.contains("L43: Caused by: java.net.SocketTimeoutException: Read timed out after 45000ms"));

        String searchReq = "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_search_output\",\"arguments\":{\"handle_id\":\"" + extractedHandle + "\",\"query\":\"SocketTimeoutException\"}}}";
        var searchRes = handler.onClientMessage(searchReq);
        var searchNode = new ObjectMapper().readTree(searchRes.respondToClient());
        assertFalse(searchNode.path("result").path("isError").asBoolean(false));
        assertTrue(searchNode.path("result").path("content").get(0).path("text").asText().contains("Match at L43"));

        // Verify session isolation & TTL expiration still hold cleanly on opaque handles
        assertEquals(EvidenceStore.Status.ACCESS_DENIED,
                store.readChunk("other-session", "up-cs015", extractedHandle, 1, 5).status());
        nowRef.set(nowRef.get().plusSeconds(61));
        assertEquals(EvidenceStore.Status.HANDLE_EXPIRED,
                store.readChunk("sess-cs015", "up-cs015", extractedHandle, 1, 5).status());
    }
}
