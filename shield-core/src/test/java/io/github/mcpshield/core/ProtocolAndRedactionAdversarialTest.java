package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class ProtocolAndRedactionAdversarialTest {
    private final ObjectMapper json = new ObjectMapper();
    private final RedactionEngine redactor = new RedactionEngine();
    private final EvidenceStore store = new EvidenceStore(60, 65536);
    private final McpProtocolHandler handler = handler("owner", false);

    private McpProtocolHandler handler(String session, boolean failClosed) {
        return new McpProtocolHandler(
                new ShieldConfig(true, failClosed, 1, Set.of(), Set.of("write"), Set.of("logs"),
                        "shield_", 60, 65536, List.of("com.erp."), null),
                redactor, store, new JvmLogCompressor(List.of("com.erp.")),
                new StatsLogger(null), session, "up");
    }

    private String call(String params) {
        return """
                {"jsonrpc":"2.0","id":2,"method":"tools/call","params":%s}
                """.formatted(params);
    }

    @Test
    void notificationsNeverDispatchOrReserveToolCalls() throws Exception {
        String notification = """
                {"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}
                """;
        assertEquals(notification, handler.onClientMessage(notification).forwardToUpstream());
        String denied = call("{\"name\":\"write\"}");
        var silent = handler.onClientMessage(denied.replace("\"id\":2,", ""));
        assertNull(silent.respondToClient());
        assertNull(silent.forwardToUpstream());
        var invalid = handler.onClientMessage(denied.replace("\"id\":2", "\"id\":null"));
        assertNull(invalid.forwardToUpstream());
        assertEquals(-32600, json.readTree(invalid.respondToClient()).at("/error/code").asInt());
        assertTrue(handler.pendingClientIds().isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"null", "42", "[]", "{\"name\":false}", "{\"name\":\"logs\",\"arguments\":42}",
            "{\"name\":\"write\",\"name\":\"logs\"}", "{\"name\":\"write\"},\"params\":{\"name\":\"logs\"}"})
    void malformedToolParamsNeverReachUpstream(String params) throws Exception {
        var action = handler.onClientMessage(call(params));
        assertNull(action.forwardToUpstream());
        assertTrue(json.readTree(action.respondToClient()).has("error"));
        assertTrue(handler.pendingClientIds().isEmpty());
    }

    @Test
    void hugeArgumentsAndUnrelatedMessagesPreserveCorrelation() throws Exception {
        String request = call("{\"name\":\"logs\",\"arguments\":{\"data\":\"" + "界".repeat(100_000) + "\"}}");
        assertEquals(request, handler.onClientMessage(request).forwardToUpstream());
        var duplicate = handler.onClientMessage(call("{\"name\":\"other\"}"));
        assertEquals(-32600, json.readTree(duplicate.respondToClient()).at("/error/code").asInt());
        for (String fields : List.of("\"method\":\"notifications/message\",\"params\"",
                "\"id\":null,\"result\"", "\"result\"")) {
            String out = handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\"," + fields
                    + ":{\"password\":\"Canary\"}}").respondToClient();
            assertFalse(out.contains("Canary"));
            assertEquals(List.of("n:2"), handler.pendingClientIds());
        }
        handler.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}");
        assertTrue(handler.pendingClientIds().isEmpty());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void mixedBlocksKeepTheirStructureOrFailClosed(boolean failClosed) throws Exception {
        var proxy = handler("owner", failClosed);
        proxy.onClientMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
        proxy.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"logs","inputSchema":{"type":"object"}}]}}
                """);
        proxy.onClientMessage(call("{\"name\":\"logs\"}"));
        String out = proxy.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":2,"result":{"content":[
                {"type":"text","text":"trace password=CanaryOne"},
                {"type":"image","mimeType":"image/png","data":"YWJj"},
                {"type":"resource","resource":{"uri":"file:///log","text":"Bearer CanaryTwo"}}]}}
                """).respondToClient();
        assertFalse(out.contains("Canary"));
        var tree = json.readTree(out);
        if (failClosed) {
            assertEquals(-32010, tree.at("/error/code").asInt());
            assertFalse(tree.has("result"));
        } else {
            var blocks = tree.at("/result/content");
            assertEquals(3, blocks.size());
            assertTrue(blocks.at("/0/text").asText().startsWith("trace password=[REDACTED:"));
            assertEquals("YWJj", blocks.at("/1/data").asText());
            assertEquals("file:///log", blocks.at("/2/resource/uri").asText());
            assertTrue(blocks.at("/2/resource/text").asText().contains("[REDACTED:"));
        }
    }

    private JsonNode chunk(McpProtocolHandler proxy, String handle, long offset, long limit) throws Exception {
        var action = proxy.onClientMessage(call("""
                {"name":"shield_read_chunk","arguments":{"handle_id":"%s","start_line":%d,"limit":%d}}
                """.formatted(handle, offset, limit)));
        assertNull(action.forwardToUpstream());
        return json.readTree(action.respondToClient()).get("result");
    }

    @Test
    void oneBasedOffsetsAndLimitsClampWithoutWrapping() throws Exception {
        String id = store.storeRedacted("owner", "up", "logs", "first\n" + "middle\n".repeat(200) + "last").handleId();
        for (long n : new long[]{0, -1, -4294967294L}) {
            assertTrue(chunk(handler, id, n, n).at("/content/0/text").asText().endsWith("\nL1: first"));
        }
        for (long n : new long[]{203, Integer.MAX_VALUE, 4294967297L}) {
            assertTrue(chunk(handler, id, n, 1).at("/content/0/text").asText().endsWith("\nL202: last"));
            assertTrue(chunk(handler, id, 1, n).at("/content/0/text").asText().endsWith("\nL200: middle"));
        }
    }

    @Test
    void unknownForeignAndEvictedHandlesReturnOnlyToolErrors() throws Exception {
        String id = store.storeRedacted("owner", "up", "logs", "private evidence").handleId();
        assertDenied(chunk(handler, "unknown", 1, 1), "HANDLE_NOT_FOUND");
        assertDenied(chunk(handler("other", false), id, 1, 1), "ACCESS_DENIED");
        store.storeRedacted("owner", "up", "logs", "x".repeat(65536));
        assertDenied(chunk(handler, id, 1, 1), "HANDLE_EVICTED");
    }

    private void assertDenied(JsonNode result, String status) {
        assertTrue(result.path("isError").asBoolean());
        assertTrue(result.at("/content/0/text").asText().startsWith("[" + status + "]"));
        assertFalse(result.toString().contains("private evidence"));
    }

    private void assertStable(String input, String expected) {
        String once = redactor.redactText(input).redactedText();
        assertEquals(expected, once);
        assertEquals(once, redactor.redactText(once).redactedText());
    }

    @Test
    void escapedJsonRetainsNeighborFieldsAtBothEncodingLevels() throws Exception {
        String raw = "{\"password\":\"Canary\\\"inside\\/path\\\\tail\",\"code\":503}";
        String safe = "{\"password\":\"[REDACTED:KV_SECRET]\",\"code\":503}";
        assertStable(raw, safe);
        assertStable(json.writeValueAsString(raw), json.writeValueAsString(safe));
    }

    @Test
    void longEscapedSecretKeepsTrailingFieldsWithoutRecursiveMatching() {
        assertStable("{\"token\":\"" + "abc\\/def\\\"".repeat(4096) + "\",\"code\":200}",
                "{\"token\":\"[REDACTED:KV_SECRET]\",\"code\":200}");
    }

    @Test
    void authorizationHeaderKeepsSpacingOnRepeatedPasses() {
        assertStable("Authorization: Bearer Ab+c/d==", "Authorization: [REDACTED:HTTP_SECRET_HEADER]");
    }

    @Test
    void prefixedPemPreservesCrLfAndTrailingEvidence() {
        assertStable("WARN  -----BEGIN PRIVATE KEY-----\r\n  DEBUG Canary\r\n  -----END PRIVATE KEY----- ok",
                "WARN  [REDACTED:PRIVATE_KEY:LINE_1]\r\n[REDACTED:PRIVATE_KEY:LINE_2]\r\n"
                        + "[REDACTED:PRIVATE_KEY:LINE_3] ok");
    }

    @Test
    void paddedTokensAndPlainAssignmentsRemainStable() {
        assertStable("Bearer Ab+c/d==,Basic XY+Z/abc=;password=Canary",
                "Bearer [REDACTED:BEARER_TOKEN],Basic [REDACTED:BASIC_AUTH];password=[REDACTED:KV_SECRET]");
    }

    @Test
    void encodedUserInfoKeepsHostAndPath() {
        assertStable("https://alice%3ACanary%40home@host/path", "https://[REDACTED:URI_CREDENTIAL]@host/path");
        assertStable("jdbc:mysql://alice:Canary%3A%40@host/db", "jdbc:mysql://[REDACTED:JDBC_URL_CREDENTIAL]@host/db");
    }

    @Test
    void adjacentTokensPreserveUnicodeAndConnectionTarget() {
        assertStable("前AKIAABCDEFGHIJKLMNOP,ghp_abcdefghijklmnopqrst;eyJabcdefgh.abcdefgh.abcdefg-|"
                        + "jdbc:mysql://alice:Canary@host/db后",
                "前[REDACTED:AWS_ACCESS_KEY],[REDACTED:GITHUB_TOKEN];[REDACTED:JWT_TOKEN]|"
                        + "jdbc:mysql://[REDACTED:JDBC_URL_CREDENTIAL]@host/db后");
    }
}
