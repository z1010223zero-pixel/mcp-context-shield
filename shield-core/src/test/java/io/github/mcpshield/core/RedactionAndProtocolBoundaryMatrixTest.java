package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class RedactionAndProtocolBoundaryMatrixTest {
    private final ObjectMapper json = new ObjectMapper();
    private final RedactionEngine engine = new RedactionEngine();
    private final McpProtocolHandler handler = new McpProtocolHandler(
            new ShieldConfig(true, false, 512, Set.of(), Set.of(), Set.of("logs"),
                    "shield_", 60, 65536, List.of(), null),
            engine, new EvidenceStore(60, 65536), new JvmLogCompressor(List.of()),
            new StatsLogger(null), "matrix", "up");

    private void checkStable(String input, String expected) {
        var first = engine.redactText(input);
        assertTrue(first.redactionCount() > 0);
        assertTrue(expected.equals(first.redactedText()));
        var second = engine.redactText(first.redactedText());
        assertTrue(expected.equals(second.redactedText()));
        assertEquals(0, second.redactionCount());
    }

    @Test
    void escapedJsonKeepsAdjacentField() throws Exception {
        String nested = json.writeValueAsString(json.createObjectNode()
                .put("password", "prefix\"tail\\end").put("status", "ok"));
        checkStable(json.writeValueAsString(nested),
                json.writeValueAsString("{\"password\":\"[REDACTED:KV_SECRET]\",\"status\":\"ok\"}"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"\n", "\r\n"})
    void pemPreservesLinesAndStopsAtFooter(String newline) {
        checkStable(String.join(newline, "before", "-----BEGIN RSA PRIVATE KEY-----", "fixture",
                        "-----END RSA PRIVATE KEY-----", "after"),
                String.join(newline, "before", "[REDACTED:PRIVATE_KEY:LINE_1]",
                        "[REDACTED:PRIVATE_KEY:LINE_2]", "[REDACTED:PRIVATE_KEY:LINE_3]", "after"));
    }

    @Test
    void standaloneCredentialsAndShortJwtPayload() {
        checkStable("AKIA" + "X".repeat(16), "[REDACTED:AWS_ACCESS_KEY]");
        checkStable("ghp_" + "x".repeat(36), "[REDACTED:GITHUB_TOKEN]");
        checkStable("Bearer " + "x".repeat(12), "Bearer [REDACTED:BEARER_TOKEN]");
        checkStable("Basic " + "X".repeat(12), "Basic [REDACTED:BASIC_AUTH]");
        for (String payload : List.of("abcdefgh_-", "e30")) {
            checkStable("eyJ" + "x".repeat(9) + "." + payload + ".abcdef_-",
                    "[REDACTED:JWT_TOKEN]");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"redis://", "rediss://", "mongodb://", "mongodb+srv://", "jdbc:postgresql://"})
    void uriRetainsHostAndPath(String scheme) {
        String tag = scheme.startsWith("jdbc:") ? "JDBC_URL_CREDENTIAL" : "URI_CREDENTIAL";
        String tail = "@db.example/db";
        String expected = scheme + "[REDACTED:" + tag + "]" + tail;
        checkStable(scheme + "user:fixture" + tail, expected);
        if (scheme.startsWith("redis")) {
            checkStable(scheme + ":fixture" + tail, expected);
        }
    }

    @Test
    void nestedToolContentRetainsShapeAndRedactsOnce() throws Exception {
        assertNotNull(handler.onClientMessage("""
                {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"logs"}}
                """).forwardToUpstream());
        var action = handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":7,"result":{"content":[
                  {"type":"text","text":"password=fixture"},
                  {"type":"resource","resource":{"uri":"file:///log","text":"password=fixture",
                    "_meta":{"credentials":[{"value":"fixture"}]}}}]}}
                """);
        var response = json.readTree(action.respondToClient());
        var blocks = response.at("/result/content");
        assertEquals(2, blocks.size());
        assertTrue("password=[REDACTED:KV_SECRET]".equals(blocks.at("/0/text").asText()));
        assertTrue("password=[REDACTED:KV_SECRET]".equals(blocks.at("/1/resource/text").asText()));
        assertEquals("file:///log", blocks.at("/1/resource/uri").asText());
        assertTrue(blocks.at("/1/resource/_meta/credentials/0/value").asText().startsWith("[REDACTED:"));
        assertEquals(0, engine.redactJsonTree(response));
        assertTrue(handler.pendingClientIds().isEmpty());
    }

    @Test
    void unknownNotificationsForwardWithoutCorrelation() throws Exception {
        String message = """
                {"jsonrpc":"2.0","method":"notifications/custom","params":{"password":"fixture"}}
                """;
        assertTrue(message.equals(handler.onClientMessage(message).forwardToUpstream()));
        var result = json.readTree(handler.onUpstreamMessage(message).respondToClient());
        assertEquals("notifications/custom", result.path("method").asText());
        assertFalse(result.has("id"));
        assertTrue(result.at("/params/password").asText().startsWith("[REDACTED:"));
        assertTrue(handler.pendingClientIds().isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"null", "true", "[]", "{}"})
    void invalidIdsCannotReserveCallsOrInvalidateCatalog(String id) throws Exception {
        String request = """
                {"jsonrpc":"2.0","method":"tools/call","params":{"name":"shield_read_chunk"},"id":%s}
                """.formatted(id);
        assertFalse(handler.admitVirtualToolCall(request).isVirtual());
        var action = handler.onClientMessage(request);
        assertNull(action.forwardToUpstream());
        var error = json.readTree(action.respondToClient());
        assertTrue(error.path("id").isNull());
        assertEquals(-32600, error.at("/error/code").asInt());
        assertTrue(handler.pendingClientIds().isEmpty());

        long generation = handler.getCatalogGeneration();
        handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","method":"notifications/tools/list_changed","id":%s}
                """.formatted(id));
        assertEquals(generation, handler.getCatalogGeneration());
    }
}
