package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class ProtocolHandlerStateMachineFuzzTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String MARKER = "/private/fixture/file password=fixtureValue";
    private final EvidenceStore store = new EvidenceStore(60, 1024 * 1024);

    private McpProtocolHandler session(String name) throws Exception {
        return new McpProtocolHandler(ShieldConfig.defaults(), new RedactionEngine(), store,
                new JvmLogCompressor(List.of()), new StatsLogger(null), name, "up", 4, 4);
    }

    private static String request(int id, String method) {
        return JSON.createObjectNode().put("jsonrpc", "2.0").put("id", id).put("method", method).toString();
    }

    private static String reply(int id) {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":{}}";
    }

    private static void error(String raw, int code) throws Exception {
        assertNotNull(raw);
        assertFalse(raw.contains("/private/") || raw.contains("fixtureValue"));
        var response = JSON.readTree(raw);
        assertEquals("2.0", response.path("jsonrpc").asText());
        assertTrue(response.has("id"));
        assertFalse(response.has("result"));
        assertEquals(code, response.at("/error/code").asInt());
        assertTrue(response.at("/error/message").isTextual());
    }

    @Test
    void interleavedSessionsMatchIndependentPendingSets() throws Exception {
        var sessions = List.of(session("a"), session("b"), session("c"));
        var pending = List.of(new HashSet<Integer>(), new HashSet<Integer>(), new HashSet<Integer>());
        var random = new Random(102);
        for (int step = 0; step < 600; step++) {
            int index = random.nextInt(sessions.size());
            var handler = sessions.get(index);
            Set<Integer> ids = pending.get(index);
            int id = random.nextInt(4);
            if (step == 300 || step == 450) {
                handler.freezeAdmission();
                var drained = handler.failAllPendingClientCalls(MARKER);
                assertEquals(ids.size(), drained.size());
                for (String raw : drained) {
                    error(raw, -32099);
                    assertTrue(ids.remove(JSON.readTree(raw).get("id").asInt()));
                }
                assertTrue(handler.failAllPendingClientCalls(MARKER).isEmpty());
            } else if (random.nextBoolean()) {
                String raw = request(id, "ping");
                var action = handler.onClientMessage(raw);
                if (!handler.isAcceptingClientRequests()) {
                    error(action.respondToClient(), -32099);
                } else if (!ids.add(id)) {
                    error(action.respondToClient(), -32600);
                } else {
                    assertEquals(raw, action.forwardToUpstream());
                }
            } else {
                var action = handler.onUpstreamMessage(reply(id));
                assertEquals(ids.remove(id) ? reply(id) : null, action.respondToClient());
            }
            for (int i = 0; i < sessions.size(); i++) {
                assertEquals(pending.get(i).size(), sessions.get(i).totalInFlightClientCount(), "step " + step);
                for (int key : pending.get(i)) {
                    assertTrue(sessions.get(i).pendingClientIds().contains("n:" + key));
                }
            }
        }
    }

    @Test
    void rejectedTransitionsAndReverseWritesPreserveOriginalRequest() throws Exception {
        var h = session("one");
        String original = request(1, "initialize");
        assertEquals(original, h.onClientMessage(original).forwardToUpstream());
        error(h.onClientMessage(request(1, "server/discover")).respondToClient(), -32600);
        assertEquals(McpProtocolHandler.PROTOCOL_CLASSIC, h.getDetectedProtocol());
        assertEquals(reply(1), h.onClientMessage(reply(1)).forwardToUpstream());
        assertTrue(h.failSinglePendingClientCall(reply(1), MARKER).isEmpty());
        assertNull(h.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1}").respondToClient());
        assertEquals(reply(1), h.onUpstreamMessage(reply(1)).respondToClient());
        assertNull(h.onUpstreamMessage(reply(1)).respondToClient());
        String reused = request(1, "ping");
        assertEquals(reused, h.onClientMessage(reused).forwardToUpstream());
        assertTrue(h.failSinglePendingClientCall(original, MARKER).isEmpty());
        error(h.failSinglePendingClientCall(reused, MARKER).orElseThrow(), -32099);
        h.freezeAdmission();
        error(h.onClientMessage(request(2, "server/discover")).respondToClient(), -32099);
        assertEquals(McpProtocolHandler.PROTOCOL_CLASSIC, h.getDetectedProtocol());
    }

    @Test
    void virtualAndForwardedCallsShareSlots() throws Exception {
        var h = session("slots");
        String local = """
                {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"shield_read_chunk"}}
                """;
        for (int id = 0; id < 4; id++) h.onClientMessage(request(id, "ping"));
        error(h.onClientMessage(local).respondToClient(), -32029);
        h.onUpstreamMessage(reply(0));
        var dispatch = h.admitVirtualToolCall(local).dispatch();
        assertNotNull(dispatch);
        error(h.onClientMessage(request(4, "ping")).respondToClient(), -32600);
        h.releaseVirtualToolId(dispatch.idNode());
        assertNotNull(h.onClientMessage(local).respondToClient());
        assertEquals(3, h.totalInFlightClientCount());
    }

    @Test
    void standardErrorsOmitRawDiagnostics() throws Exception {
        var h = session("errors");
        error(h.onClientMessage("{\"id\":1,\"params\":\"" + MARKER + "\"}").respondToClient(), -32600);
        error(h.onClientMessage("""
                {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":[]}}
                """.formatted(MARKER)).respondToClient(), -32602);
        for (int code : List.of(-32600, -32601, -32602)) {
            String raw = request(1, "extension/custom");
            assertEquals(raw, h.onClientMessage(raw).forwardToUpstream());
            String response = h.onUpstreamMessage("""
                    {"jsonrpc":"2.0","id":1,"error":{"code":%d,"message":"%s","data":{"path":"%s"}}}
                    """.formatted(code, MARKER, MARKER)).respondToClient();
            error(response, code);
            assertEquals(1, JSON.readTree(response).get("id").asInt());
            assertEquals(0, h.totalInFlightClientCount());
        }
    }

    @Test
    void overDepthFramesLeaveCorrelationIntact() throws Exception {
        var h = session("depth");
        String tree = "[".repeat(300) + "\"" + MARKER + "\"" + "]".repeat(300);
        String frame = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"tree\":" + tree + "}}";
        error(h.onClientMessage(frame).respondToClient(), -32600);
        assertEquals(0, h.totalInFlightClientCount());
        h.onClientMessage(request(1, "ping"));
        assertNull(h.onUpstreamMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":" + tree + "}").respondToClient());
        assertEquals(reply(1), h.onUpstreamMessage(reply(1)).respondToClient());
    }

    @Test
    void unreadableConfigurationOmitsPath(@TempDir Path dir) {
        var ex = assertThrows(IOException.class, () -> ShieldConfig.loadYaml(dir.resolve("fixtureValue.yaml")));
        assertEquals("Cannot read configuration", ex.getMessage());
        assertNull(ex.getCause());
    }
}
